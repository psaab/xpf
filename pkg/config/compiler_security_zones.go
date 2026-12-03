package config

import (
	"strconv"
	"strings"
)

const nestedHostInboundChildMarker13106 = "nested-host-inbound-child:"

// parseHostInboundNode parses a `host-inbound-traffic { system-services ...;
// protocols ...; }` subtree into a HostInboundTraffic. It is the SSOT for both
// the zone-level stanza and the per-interface override (#3362).
// A present stanza always returns a non-nil struct, even if it has no recognized
// tokens. Unknown children remain attached for diagnostics. This preserves the
// historical zone-level behaviour where an empty stanza means "the operator
// opened nothing" → host-inbound enforcing, deny-all. A nil node (no stanza)
// returns nil.
func parseHostInboundNode(n *Node) *HostInboundTraffic {
	if n == nil {
		return nil
	}
	hib := &HostInboundTraffic{}
	// #8662 moves valid packed child statements into Children. A surviving
	// tail therefore starts with a child keyword the typed reader cannot bind.
	if len(n.Keys) > 1 {
		keyword := n.Keys[1]
		if keyword != "" && !zoneInterfaceHostInboundBodyKeywords[keyword] {
			hib.UnknownChildren = append(hib.UnknownChildren, keyword)
		}
	}

	var services, protocols []string
	var servicesExcept, protocolsExcept []string
	var servicesMalformed, protocolsMalformed bool
	for _, hit := range n.Children {
		switch hit.Name() {
		case "system-services":
			// #3703: system-services is a multi-value value-tail leaf. A
			// bracket / single-line / repeated list carries values as the
			// leaf's Keys[1:] AND/OR one-per-child; read BOTH via the
			// recursive except-aware walker so every token reaches the
			// compiled slice (the #2419 collapse bug).
			values, excluded, malformed := hostInboundExceptParts(hit)
			if len(malformed) > 0 {
				servicesMalformed = true
				for _, token := range malformed {
					hib.UnknownChildren = append(hib.UnknownChildren, nestedHostInboundChildMarker13106+token)
				}
			}
			services = append(services, values...)
			servicesExcept = append(servicesExcept, excluded...)
		case "protocols":
			values, excluded, malformed := hostInboundExceptParts(hit)
			if len(malformed) > 0 {
				protocolsMalformed = true
				for _, token := range malformed {
					hib.UnknownChildren = append(hib.UnknownChildren, nestedHostInboundChildMarker13106+token)
				}
			}
			protocols = append(protocols, values...)
			protocolsExcept = append(protocolsExcept, excluded...)
		default:
			if keyword := hit.Name(); keyword != "" && !zoneInterfaceApplyMetaKeyword(keyword) {
				hib.UnknownChildren = append(hib.UnknownChildren, keyword)
			}
		}
	}
	// A malformed descendant poisons its whole admission dimension on tolerant
	// load, so a dropped nested exclusion can never leave its parent `all` open.
	// #16000: an unrecognized `except` operand poisons its dimension the same
	// way. The positive admission is cleared, but the operand itself is kept
	// in BOTH the positive list and the exclusion provenance: the strict token
	// gate then still rejects it by name (its pre-#16000 behaviour, pinned by
	// #10292/#12054), the tolerant token warning still names it, and a later
	// merge/cross-scope re-filter sees the unknown exclusion and re-poisons
	// instead of resurrecting the sibling's full admit.
	servicesUnknownExcept := hostInboundHasUnknownExceptOperand(servicesExcept, KnownHostInboundSystemServices)
	protocolsUnknownExcept := hostInboundHasUnknownExceptOperand(protocolsExcept, KnownHostInboundProtocols)
	if servicesUnknownExcept {
		services = keepUnknownExceptOperandsOnly(services, servicesExcept, KnownHostInboundSystemServices)
	}
	if protocolsUnknownExcept {
		protocols = keepUnknownExceptOperandsOnly(protocols, protocolsExcept, KnownHostInboundProtocols)
	}
	if servicesMalformed {
		services, servicesExcept = nil, nil
	}
	if protocolsMalformed {
		protocols, protocolsExcept = nil, nil
	}
	hib.SystemServices = hostInboundFilterExcept(services, servicesExcept, false)
	hib.Protocols = hostInboundFilterExcept(protocols, protocolsExcept, true)
	// A poisoned dimension must not retain a live full admit: the retained
	// `any-service` marker above is only for the #12054 gate, so clear every
	// effective full-admit token (trim-aware) from the enforcement list.
	if servicesUnknownExcept {
		hib.SystemServices = stripEffectiveFullAdmit16000(hib.SystemServices)
	}
	hib.systemServicesExcept = servicesExcept
	hib.protocolsExcept = protocolsExcept
	hib.systemServicesHasAll = hostInboundHasAllToken(services)
	hib.protocolsHasAll = hostInboundHasAllToken(protocols)
	for _, svc := range services {
		if HostInboundFullAdmitService(svc) {
			hib.systemServicesHasFullAdmit = true
		}
	}
	hib.nonCanonicalSystemServices = hostInboundNonCanonicalTokens(services, KnownHostInboundSystemServices)
	hib.nonCanonicalProtocols = hostInboundNonCanonicalTokens(protocols, KnownHostInboundProtocols)
	hib.UnknownChildren = dedupHostInboundTokens(hib.UnknownChildren)
	return hib
}

// hostInboundExceptParts reads one system-services / protocols subtree,
// returning positive values, exclusions, and unsupported nested children.
// Supported exclusion shapes are `X except` and `X { except; }`; nested values
// (for example `all { ssh except; }`) are unsupported and poison their
// admission dimension on tolerant ingestion. A child `{ except; }` attached
// to a parent carrying more than one value token (for example
// `[ ssh telnet ] { except; }`, #14344) is likewise unsupported: the braced
// modifier has no single operand, so it is recorded as malformed rather
// than excluding only the parent's final token and admitting the rest.
func hostInboundExceptParts(n *Node) (values, excluded, malformed []string) {
	if n == nil || len(n.Keys) == 0 {
		return nil, nil, nil
	}

	// appendKeys preserves the boundary of one AST value node while recognizing
	// an inline modifier in that node's own key tail. It returns every value
	// token it appended for this node so a following child `{ except; }` can
	// tell whether it has exactly one operand.
	appendKeys := func(node *Node, start int) []string {
		var nodeValues []string
		previous := ""
		previousExcept := false
		for i := start; i < len(node.Keys); i++ {
			token := node.Keys[i]
			if token == node.Keys[0] && i > 0 && !node.KeyQuoted(i) {
				continue
			}
			if token == "" {
				continue
			}
			if token == "except" && !node.KeyQuoted(i) && previous != "" && !previousExcept {
				excluded = append(excluded, previous)
				// The excluded token is not a positive value of this node;
				// drop it so nodeValues counts positive operands only.
				if len(nodeValues) > 0 {
					nodeValues = nodeValues[:len(nodeValues)-1]
				}
				previousExcept = true
				continue
			}
			values = append(values, token)
			nodeValues = append(nodeValues, token)
			previous = token
			previousExcept = token == "except" && !node.KeyQuoted(i)
		}
		return nodeValues
	}

	var walkValue func(*Node)
	walkValue = func(node *Node) {
		if node == nil || len(node.Keys) == 0 {
			return
		}
		nodeValues := appendKeys(node, 0)
		for _, child := range node.Children {
			if len(child.Keys) == 0 {
				continue
			}
			if child.Keys[0] == "except" && !child.KeyQuoted(0) {
				if len(child.Keys) == 1 && len(child.Children) == 0 &&
					len(nodeValues) == 1 && len(node.Children) == 1 {
					excluded = append(excluded, nodeValues[0])
					continue
				}
				if len(child.Keys) == 1 && len(child.Children) == 0 &&
					len(node.Children) == 1 && len(nodeValues) > 1 {
					// #14344: a multi-token parent has no single operand
					// for its child `{ except; }`. Name the first token
					// so the diagnostic identifies the authored list;
					// appending it as malformed poisons this dimension
					// on tolerant load.
					malformed = append(malformed, nodeValues[0])
					continue
				}
				malformed = append(malformed, child.Keys[0])
				continue
			}
			// A nested value block such as all { ssh except; } is unsupported.
			// Preserve its authored value in the diagnostic; the caller clears
			// this dimension to fail closed on tolerant ingestion.
			malformed = append(malformed, child.Keys[0])
		}
	}

	// The root keyword's first key is the container name; its remaining keys
	// are one inline value sequence. A braced body on that root sequence
	// (`system-services [ ssh telnet ] { except; }`) arrives as a child of
	// the root itself, so it must go through the same single-operand check
	// as any other value node instead of being read as a plain child value.
	rootValues := appendKeys(n, 1)
	if len(n.Children) == 1 && len(n.Children[0].Keys) > 0 &&
		n.Children[0].Keys[0] == "except" && !n.Children[0].KeyQuoted(0) {
		child := n.Children[0]
		if len(child.Keys) == 1 && len(child.Children) == 0 && len(rootValues) == 1 {
			excluded = append(excluded, rootValues[0])
		} else if len(child.Keys) == 1 && len(child.Children) == 0 && len(rootValues) > 1 {
			malformed = append(malformed, rootValues[0])
		} else {
			malformed = append(malformed, child.Keys[0])
		}
		return values, excluded, malformed
	}
	for _, child := range n.Children {
		walkValue(child)
	}
	return values, excluded, malformed
}

func hostInboundHasAllToken(tokens []string) bool {
	for _, token := range tokens {
		if strings.EqualFold(token, "all") {
			return true
		}
	}
	return false
}

// hostInboundHasUnknownExceptOperand reports whether any exclusion operand is
// outside the recognized token set for its dimension. Tokens are normalized
// (trim + lower-case) before the decision: a whitespace-padded or wrong-case
// spelling of a known token (e.g. `" any-service "`, `SSH`) is non-canonical,
// which strict rejects separately, not unknown — and enforcement trims and
// lower-cases before matching, so the poison decision must see the same
// effective token or a padded `any-service` would survive as a full admit.
func hostInboundHasUnknownExceptOperand(except []string, known map[string]bool) bool {
	for _, token := range except {
		if !known[hostInboundEffectiveToken(token)] {
			return true
		}
	}
	return false
}

// hostInboundEffectiveToken is the token enforcement actually sees:
// whitespace-trimmed and case-folded. Every poison / keep decision is made
// on this form, never on the raw authored spelling.
func hostInboundEffectiveToken(token string) string {
	return strings.ToLower(strings.TrimSpace(token))
}

func hostInboundNonCanonicalTokens(tokens []string, known map[string]bool) []string {
	var out []string
	for _, token := range tokens {
		canonical := strings.ToLower(token)
		if token != canonical && known[canonical] {
			out = append(out, token)
		}
	}
	return out
}

// keepUnknownExceptOperandsOnly reduces a poisoned dimension's positive list
// to just its unrecognized exclusion operands, plus a retained `any-service`
// full-admit token. Operands stay positive so the strict token gate and the
// tolerant token warning keep naming them (the operand already rides the
// positive list via appendKeys); every other recognized admission (`all`,
// named services) is dropped so the dimension admits nothing. `any-service`
// is kept verbatim (pre-#16000 shape) so the #12054 full-admit gate keeps
// seeing the stanza; stripping it from the effective list happens in the
// callers via poisonUnknownExceptDimension.
func keepUnknownExceptOperandsOnly(tokens, except []string, known map[string]bool) []string {
	var out []string
	for _, token := range tokens {
		for _, operand := range except {
			if token == operand && !known[hostInboundEffectiveToken(operand)] {
				out = append(out, token)
			}
		}
		if HostInboundFullAdmitService(token) {
			out = append(out, token)
		}
	}
	return out
}

// stripUnknownExceptOperands removes unrecognized exclusion operands from an
// effective (post-filter) token list, leaving the remaining — unrecognized —
// positive tokens visible to the strict/tolerant token diagnostics while the
// recognized admissions stay cleared.
func stripUnknownExceptOperands(tokens, except []string, known map[string]bool) []string {
	out := tokens[:0]
	for _, token := range tokens {
		unknownOperand := false
		for _, operand := range except {
			if token == operand && !known[hostInboundEffectiveToken(operand)] {
				unknownOperand = true
			}
		}
		if !unknownOperand {
			out = append(out, token)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// stripEffectiveFullAdmit16000 removes every token whose effective
// (trimmed, case-folded) form is the full-admit token. Used on a poisoned
// dimension so neither `any-service` nor a padded `" any-service "` can
// reach enforcement as a live packet-wide admit.
func stripEffectiveFullAdmit16000(tokens []string) []string {
	out := tokens[:0]
	for _, token := range tokens {
		if !HostInboundFullAdmitService(token) {
			out = append(out, token)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// poisonUnknownExceptDimension clears every recognized admission from an
// effective token list when the combined exclusion provenance carries an
// unrecognized operand (#16000). The keep decision uses the normalized
// (trim + lower-case) token enforcement sees, so a padded `" any-service "`
// is recognized as the full-admit token and cleared like any other
// recognized admission instead of surviving to be trimmed into a live
// full admit downstream. Unrecognized tokens themselves survive: they
// admit nothing on either enforcement surface and keep the strict /
// tolerant token diagnostics naming the operand.
func poisonUnknownExceptDimension(tokens, except []string, known map[string]bool) []string {
	if !hostInboundHasUnknownExceptOperand(except, known) {
		return tokens
	}
	out := tokens[:0]
	for _, token := range tokens {
		if !known[hostInboundEffectiveToken(token)] {
			out = append(out, token)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// hostInboundFilterExcept applies exclusions to one complete leaf stanza.
// Filtering after all same-key children are aggregated is required for flat
// SetPath trees, where `all` and `X except` are sibling nodes.
//
// `all` is materialized only when an exclusion is present. Positives are
// filtered by their family-scoped L4 matches as well as names, so an alias
// cannot re-admit an excluded tuple — including when exclusions were retained
// across merged same-key stanzas or across the #3720 physical/unit override
// union (MergeHostInboundTraffic, #12317). The services plane gained tuple
// subtraction in #12053; the protocols plane follows in #12318 (igmp/dvmrp
// share proto 2).
func hostInboundFilterExcept(tokens, excluded []string, protocols bool) []string {
	if len(excluded) == 0 {
		return tokens
	}
	excludedSet := make(map[string]bool, len(excluded))
	for _, token := range excluded {
		// Normalize (trim + lower-case) before lookup: a padded `" SSH "`
		// operand is the ssh exclusion enforcement sees, so it must build
		// the same exclusion set — otherwise it subtracts nothing and ssh
		// stays admitted under `all`.
		canonical := hostInboundEffectiveToken(token)
		known := KnownHostInboundProtocols[canonical]
		if !protocols {
			known = KnownHostInboundSystemServices[canonical]
		}
		if known {
			excludedSet[canonical] = true
		}
	}
	var expansion []string
	if protocols {
		expansion = HostInboundAllExpansionProtocols()
	} else {
		expansion = HostInboundAllExpansionServices()
	}
	excludedMatches := make(map[string][]L4Match)
	for _, token := range excluded {
		// These meta-tokens have no tuple of their own. In particular,
		// expanding an excluded `all` here would poison the union against
		// every concrete token.
		canonical := hostInboundEffectiveToken(token)
		if canonical == "all" || canonical == "any-service" {
			continue
		}
		if protocols {
			if !KnownHostInboundProtocols[canonical] {
				continue
			}
			for _, family := range []string{"ip", "ip6"} {
				excludedMatches[family] = append(excludedMatches[family], HostInboundProtocolMatch(canonical, family)...)
			}
			continue
		}
		if !KnownHostInboundSystemServices[canonical] {
			continue
		}
		for _, family := range []string{"ip", "ip6"} {
			for _, m := range HostInboundServiceMatch(canonical, family) {
				if !m.Reject {
					excludedMatches[family] = append(excludedMatches[family], m)
				}
			}
		}
	}
	out := make([]string, 0, len(tokens)+len(expansion))
	invalidExcept := false
	for _, token := range tokens {
		canonical := hostInboundEffectiveToken(token)
		if canonical == "except" {
			invalidExcept = true
			continue
		}
		if excludedSet[canonical] {
			continue
		}
		if canonical == "all" {
			for _, expanded := range expansion {
				if excludedSet[strings.ToLower(expanded)] || hostInboundTokenMatchesAny(expanded, excludedMatches, protocols) {
					continue
				}
				out = append(out, expanded)
			}
			continue
		}
		if hostInboundTokenMatchesAny(canonical, excludedMatches, protocols) {
			continue
		}
		out = append(out, token)
	}
	if invalidExcept {
		// A malformed/consecutive modifier must stay visible to the existing
		// strict token gate; never silently accept it as an empty exclusion.
		out = append(out, "except")
	}
	return out
}

// hostInboundTokenMatchesAny compares one concrete service or protocol token
// with the excluded matches for its own family. Full-admit tokens have no
// tuple and reject-only tuples are not admissions, so neither is reduced by
// this check. Protocols have no reject-only token (no Reject arm exists on
// that plane), but the guard is shared so the two planes cannot diverge.
func hostInboundTokenMatchesAny(token string, excluded map[string][]L4Match, protocols bool) bool {
	for family, matches := range excluded {
		var candidates []L4Match
		if protocols {
			candidates = HostInboundProtocolMatch(token, family)
		} else {
			candidates = HostInboundServiceMatch(token, family)
		}
		for _, candidate := range candidates {
			if candidate.Reject {
				continue
			}
			for _, exclusion := range matches {
				if hostInboundL4MatchesIntersect(candidate, exclusion) {
					return true
				}
			}
		}
	}
	return false
}

// mergeHostInbound unions the SystemServices and Protocols of src into dst,
// implementing Junos merge semantics for repeated host-inbound-traffic blocks
// under one zone or interface (#4544). A hand-authored `load override` config
// can carry two literal `host-inbound-traffic { ... }` blocks; the hierarchical
// parser keeps them as separate same-key siblings (it does not merge same-key
// blocks — unlike flat-set SetPath / load-merge, which route through a
// same-key-container reuse and are structurally immune), so the compiler must
// union them here. Otherwise the second block silently overwrites the first
// (zone level) or is ignored (interface level), narrowing host-inbound
// admission — a service DoS — or fail-opening it if the dropped block was the
// restrictive one, versus what the operator authored.
//
// dst is nil for the first block, in which case src is returned UNCHANGED so a
// SINGLE block stays byte-identical to the pre-#4544 behaviour (no dedup, no
// copy — a single block preserves its exact token multiset). Only dimensions
// receiving values from a second block are deduplicated (first-seen order
// preserved); an empty source positive list does not deduplicate existing tokens.
// src nil (no stanza) is a no-op. Exclusion provenance is
// merged with the positive lists so a restrictive sibling block cannot be
// erased by the positive-list union.
func mergeHostInbound(dst, src *HostInboundTraffic) *HostInboundTraffic {
	if src == nil {
		return dst
	}
	if dst == nil {
		return src
	}
	if len(src.SystemServices) > 0 {
		dst.SystemServices = dedupHostInboundTokens(append(dst.SystemServices, src.SystemServices...))
	}
	if len(src.Protocols) > 0 {
		dst.Protocols = dedupHostInboundTokens(append(dst.Protocols, src.Protocols...))
	}
	dst.systemServicesExcept = append(dst.systemServicesExcept, src.systemServicesExcept...)
	dst.protocolsExcept = append(dst.protocolsExcept, src.protocolsExcept...)
	dst.systemServicesHasAll = dst.systemServicesHasAll || src.systemServicesHasAll
	dst.protocolsHasAll = dst.protocolsHasAll || src.protocolsHasAll
	dst.systemServicesHasFullAdmit = dst.systemServicesHasFullAdmit || src.systemServicesHasFullAdmit
	dst.nonCanonicalSystemServices = append(dst.nonCanonicalSystemServices, src.nonCanonicalSystemServices...)
	dst.nonCanonicalProtocols = append(dst.nonCanonicalProtocols, src.nonCanonicalProtocols...)
	dst.UnknownChildren = dedupHostInboundTokens(append(dst.UnknownChildren, src.UnknownChildren...))
	dst.SystemServices = poisonUnknownExceptDimension(hostInboundFilterExcept(dst.SystemServices, dst.systemServicesExcept, false), dst.systemServicesExcept, KnownHostInboundSystemServices)
	dst.Protocols = poisonUnknownExceptDimension(hostInboundFilterExcept(dst.Protocols, dst.protocolsExcept, true), dst.protocolsExcept, KnownHostInboundProtocols)
	return dst
}

// cloneHostInbound returns a deep copy of src (fresh backing arrays for both
// admission dimensions and exclusion provenance), preserving the
// exact token multiset and order — a copy is value-identical, it only breaks
// POINTER identity.
//
// Required by the #6391 multi-member fan. mergeHostInbound returns src UNCHANGED
// when dst is nil (the deliberate #4544 no-copy fast path), so fanning one parsed
// body across N member names would otherwise store the SAME pointer under N map
// keys. A later mergeHostInbound into any one of them mutates dst IN PLACE, so a
// subsequent single-scoped override on one member would silently surface on all
// the others:
//
//	interfaces {
//	    [ a b ] { host-inbound-traffic { system-services ssh; } }
//	    a       { host-inbound-traffic { system-services ping; } }
//	}
//
// With a shared pointer, merging `ping` into a mutates the value b also points
// at, so b wrongly admits ping. Cloning per key keeps the members independent.
// Pinned by TestHostInbound6391BracketBodyMembersDoNotShareBackingStore.
func cloneHostInbound(src *HostInboundTraffic) *HostInboundTraffic {
	if src == nil {
		return nil
	}
	return &HostInboundTraffic{
		SystemServices:             append([]string(nil), src.SystemServices...),
		Protocols:                  append([]string(nil), src.Protocols...),
		UnknownChildren:            append([]string(nil), src.UnknownChildren...),
		systemServicesExcept:       append([]string(nil), src.systemServicesExcept...),
		protocolsExcept:            append([]string(nil), src.protocolsExcept...),
		systemServicesHasAll:       src.systemServicesHasAll,
		protocolsHasAll:            src.protocolsHasAll,
		systemServicesHasFullAdmit: src.systemServicesHasFullAdmit,
		nonCanonicalSystemServices: append([]string(nil), src.nonCanonicalSystemServices...),
		nonCanonicalProtocols:      append([]string(nil), src.nonCanonicalProtocols...),
	}
}

// dedupHostInboundTokens removes duplicate entries while preserving first-seen
// order. Parsing normalizes unknown children too; repeated host-inbound blocks
// use the same helper when merging their retained children.
func dedupHostInboundTokens(vals []string) []string {
	if len(vals) < 2 {
		return vals
	}
	seen := make(map[string]struct{}, len(vals))
	out := make([]string, 0, len(vals))
	for _, v := range vals {
		if _, ok := seen[v]; ok {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	return out
}

// bracketedGroupInstances8794 is namedInstances with Junos's bracketed zone GROUP
// fanned out: `security-zone [ trust untrust ] { screen edge; }` yields one
// instance per name, each sharing the body.
//
// #8810: NOT zone-specific despite where it lives. The same shape appears at
// `chassis device-map interface [ a b ]` and `protocols ospf area <a>
// interface [ a b ]`, so the helper is named for the SHAPE rather than the
// container. It was `zoneGroupInstances8794` while zones were its only caller;
// a zone-named helper enumerating a device-map reads as a mistake.
//
// #8794: namedInstances takes Keys[1] as the name and DISCARDS Keys[2:], so a
// group produced only its first zone. Not a missing body -- the later zone was
// never created:
//
//	security-zone [ trust untrust ] { screen edge; }   -> 1 zone
//	two explicit blocks                                -> 2 zones
//
// and the syntax is affirmatively supported (formatset_container_bracket_6668
// declares it valid with wantCommit: true).
//
// THE DISCRIMINATOR IS MEASURED, NOT ASSUMED, and it is why this cannot sweep
// in a packed tail. The lexer strips brackets, so the parser gives:
//
//	security-zone [ trust untrust ] { screen edge; }  Keys=[..trust untrust] children=1
//	security-zone trust untrust     { screen edge; }  Keys=[..trust untrust] children=1  (identical)
//	security-zone trust screen edge;                  Keys=[..trust screen edge] children=0
//
// A group has surplus keys AND a braced body; a packed tail has surplus keys
// and NO children. The two cannot overlap, so this is disjoint from the #8690
// normalizer's `len(Children) == 0` construction. A braced apply-macro header
// is also a multi-key node with children, but `apply-macro` owns its name and
// body rather than adding zone names; stop fanout and hide that body from zone readers.
//
// The parser records KeysBracketed, so an apply-macro token is cut off only
// when it is not itself a bracketed zone member. That matters for a literal
// zone named `apply-macro`. Older or synthesized trees may lack this metadata;
// in those trees the token is treated as an apply statement, matching the
// conservative default for keys whose provenance is unknown.
//
// Scoped to zones deliberately. namedInstances is shared by many containers and
// fanning it out globally would change every one of them; that is a separate
// decision with its own evidence.
func bracketedGroupInstances8794(nodes []*Node) []struct {
	name string
	node *Node
} {
	var out []struct {
		name string
		node *Node
	}
	for _, child := range nodes {
		if len(child.Keys) >= 3 && len(child.Children) > 0 {
			instanceNode := child
			discardMacroBody := false
			// apply-macro in a security-zone header consumes its name and
			// optional body instead of naming zones. Keep its token in the
			// group only when bracket provenance says it was authored as an
			// actual bracketed member (for example, a zone named apply-macro).
			for i, nm := range child.Keys[1:] {
				if child.Name() == "security-zone" && nm == "apply-macro" && !child.KeyBracketed(i+1) {
					discardMacroBody = true
					break
				}
			}
			if discardMacroBody {
				// The parser attaches the macro's braced payload as this node's
				// children. Give zone readers a bodyless view so macro content
				// is not compiled as zone properties.
				copy := *child
				copy.Children = nil
				copy.IsLeaf = true
				instanceNode = &copy
			}
			for i, nm := range child.Keys[1:] {
				if child.Name() == "security-zone" && nm == "apply-macro" && !child.KeyBracketed(i+1) {
					break
				}
				out = append(out, struct {
					name string
					node *Node
				}{nm, instanceNode})
			}
			continue
		}
		out = append(out, namedInstances([]*Node{child})...)
	}
	return out
}

// functionalZoneManagementSchema15668 resolves the schema body of
// `security zones functional-zone management` for the #9792 packed-run
// expansion at the functional-zone compile site.
func functionalZoneManagementSchema15668() *schemaNode {
	return refFunctionalZoneMgmt.resolve()
}

// managementFunctionalZoneInstances15668 returns every functional-zone
// management body under zones. It keeps the reader's existing handling of
// compact headers and expands only packed host-inbound-traffic tails; other
// functional-zone packed properties remain unchanged.
func managementFunctionalZoneInstances15668(zonesNode *Node) []*Node {
	var out []*Node
	managementSchema := functionalZoneManagementSchema15668()
	var hostInboundSchema *schemaNode
	if managementSchema != nil {
		hostInboundSchema = managementSchema.children["host-inbound-traffic"]
	}
	for _, fz := range zonesNode.FindChildren("functional-zone") {
		var packed *Node
		if len(fz.Children) == 1 && len(fz.Children[0].Keys) > 1 &&
			fz.Children[0].Keys[0] == "management" && fz.Children[0].Keys[1] == "host-inbound-traffic" &&
			hostInboundSchema != nil {
			packed = fz.Children[0]
		}
		// Preserve the existing nested management bodies even when this
		// functional-zone node also carries a compact management header.
		for _, mgmt := range fz.FindChildren("management") {
			// #18788: skip only the single packed management leaf rebuilt by
			// the special arm below. Packed leaves with siblings must still be
			// emitted through the generic path.
			if mgmt == packed {
				continue
			}
			out = append(out, functionalZoneManagementBody15668(mgmt))
		}
		// #18788: the braced functional-zone header can itself carry the
		// packed management tail as its Keys (`functional-zone { management
		// host-inbound-traffic ...; }` parses to one leaf node). Rebuild it
		// through the same declared HIB path as the two-level form below.
		if packed != nil {
			hostInbound := *packed
			hostInbound.replaceKeys(
				packed.Keys[1:],
				maskSlice(keyMask(packed.KeysQuoted, len(packed.Keys)), 1, len(packed.Keys)),
				maskSlice(keyMask(packed.KeysBracketed, len(packed.Keys)), 1, len(packed.Keys)),
				packed.BracketedClosed,
			)
			if children := packedBodyChildren(&hostInbound, hostInboundSchema); len(children) > 0 {
				mgmt := *packed
				mgmt.replaceKeys(
					packed.Keys[:1],
					maskSlice(keyMask(packed.KeysQuoted, len(packed.Keys)), 0, 1),
					maskSlice(keyMask(packed.KeysBracketed, len(packed.Keys)), 0, 1),
					packed.BracketedClosed,
				)
				mgmt.Children = []*Node{
					functionalZoneHostInboundBody15668(&hostInbound, children),
				}
				mgmt.IsLeaf = false
				out = append(out, &mgmt)
				continue
			}
			// #18788: unexpanded declared HIB tail - surface it (see the
			// two-level arm below) instead of swallowing the tokens.
			hostInbound.replaceKeys(
				packed.Keys[1:],
				maskSlice(keyMask(packed.KeysQuoted, len(packed.Keys)), 1, len(packed.Keys)),
				maskSlice(keyMask(packed.KeysBracketed, len(packed.Keys)), 1, len(packed.Keys)),
				packed.BracketedClosed,
			)
			mgmt := *packed
			mgmt.replaceKeys(
				packed.Keys[:1],
				maskSlice(keyMask(packed.KeysQuoted, len(packed.Keys)), 0, 1),
				maskSlice(keyMask(packed.KeysBracketed, len(packed.Keys)), 0, 1),
				packed.BracketedClosed,
			)
			mgmt.Children = []*Node{
				functionalZoneHostInboundBody15668(&hostInbound, nil),
			}
			mgmt.IsLeaf = false
			out = append(out, &mgmt)
			continue
		}
		if len(fz.Keys) <= 1 || fz.Keys[1] != "management" {
			continue
		}
		if len(fz.Keys) > 2 && fz.Keys[2] == "host-inbound-traffic" &&
			len(fz.Children) == 0 && hostInboundSchema != nil {
			// The two-level packed form stores HIB and its values on the
			// functional-zone node's Keys. Rebuild only this declared path.
			hostInbound := *fz
			hostInbound.replaceKeys(
				fz.Keys[2:],
				maskSlice(keyMask(fz.KeysQuoted, len(fz.Keys)), 2, len(fz.Keys)),
				maskSlice(keyMask(fz.KeysBracketed, len(fz.Keys)), 2, len(fz.Keys)),
				fz.BracketedClosed,
			)
			children := packedBodyChildren(&hostInbound, hostInboundSchema)
			if len(children) > 0 {
				mgmt := *fz
				mgmt.replaceKeys(
					fz.Keys[1:2],
					maskSlice(keyMask(fz.KeysQuoted, len(fz.Keys)), 1, 2),
					maskSlice(keyMask(fz.KeysBracketed, len(fz.Keys)), 1, 2),
					fz.BracketedClosed,
				)
				mgmt.Children = []*Node{
					functionalZoneHostInboundBody15668(&hostInbound, children),
				}
				mgmt.IsLeaf = false
				out = append(out, &mgmt)
				continue
			}
			// #18788: expansion produced nothing for a declared HIB tail
			// (e.g. a misspelled child keyword). Do NOT fall through to the
			// compact-header reader, which swallows the tokens silently;
			// surface the tail as the management body's HIB child (keeping
			// its packed Keys) so parseHostInboundNode records the unknown
			// keyword and the strict gate rejects it like the ordinary path.
			hostInbound.replaceKeys(
				fz.Keys[2:],
				maskSlice(keyMask(fz.KeysQuoted, len(fz.Keys)), 2, len(fz.Keys)),
				maskSlice(keyMask(fz.KeysBracketed, len(fz.Keys)), 2, len(fz.Keys)),
				fz.BracketedClosed,
			)
			mgmt := *fz
			mgmt.replaceKeys(
				fz.Keys[1:2],
				maskSlice(keyMask(fz.KeysQuoted, len(fz.Keys)), 1, 2),
				maskSlice(keyMask(fz.KeysBracketed, len(fz.Keys)), 1, 2),
				fz.BracketedClosed,
			)
			mgmt.Children = []*Node{
				functionalZoneHostInboundBody15668(&hostInbound, nil),
			}
			mgmt.IsLeaf = false
			out = append(out, &mgmt)
			continue
		}
		// Keep the existing compact-header reader for non-HIB tails.
		out = append(out, functionalZoneManagementBody15668(fz))
	}
	return out
}

// functionalZoneManagementBody15668 expands packed host-inbound-traffic
// children inside a functional-zone body. The regular security-zone reader
// reaches the same form through the compact normalizer's scope entry, but this
// separate functional-zone AST path must supply the HIB child body itself.
func functionalZoneManagementBody15668(mgmt *Node) *Node {
	if mgmt == nil {
		return mgmt
	}
	// #18788: a packed management statement (`management host-inbound-traffic
	// ...;` inside a braced functional-zone) arrives as ONE leaf node whose
	// Children are empty but whose Keys carry the HIB tail. Expand it here;
	// an unexpandable tail keeps its packed Keys so the unknown-child gate
	// sees it instead of the tokens vanishing.
	if len(mgmt.Children) == 0 && len(mgmt.Keys) > 1 && mgmt.Keys[0] == "management" &&
		mgmt.Keys[1] == "host-inbound-traffic" {
		schema := functionalZoneManagementSchema15668()
		if schema == nil {
			return mgmt
		}
		hibSchema := schema.children["host-inbound-traffic"]
		if hibSchema == nil {
			return mgmt
		}
		hostInbound := *mgmt
		hostInbound.replaceKeys(
			mgmt.Keys[1:],
			maskSlice(keyMask(mgmt.KeysQuoted, len(mgmt.Keys)), 1, len(mgmt.Keys)),
			maskSlice(keyMask(mgmt.KeysBracketed, len(mgmt.Keys)), 1, len(mgmt.Keys)),
			mgmt.BracketedClosed,
		)
		children := packedBodyChildren(&hostInbound, hibSchema)
		out := *mgmt
		out.replaceKeys(
			mgmt.Keys[:1],
			maskSlice(keyMask(mgmt.KeysQuoted, len(mgmt.Keys)), 0, 1),
			maskSlice(keyMask(mgmt.KeysBracketed, len(mgmt.Keys)), 0, 1),
			mgmt.BracketedClosed,
		)
		out.Children = []*Node{
			functionalZoneHostInboundBody15668(&hostInbound, children),
		}
		out.IsLeaf = false
		return &out
	}
	if len(mgmt.Children) == 0 {
		return mgmt
	}
	managementSchema := functionalZoneManagementSchema15668()
	if managementSchema == nil {
		return mgmt
	}
	hostInboundSchema := managementSchema.children["host-inbound-traffic"]
	if hostInboundSchema == nil {
		return mgmt
	}
	var expanded []*Node
	for i, prop := range mgmt.Children {
		if prop == nil || prop.Name() != "host-inbound-traffic" {
			continue
		}
		children := packedBodyChildren(prop, hostInboundSchema)
		same := len(children) == len(prop.Children)
		if same {
			for j := range children {
				if children[j] != prop.Children[j] {
					same = false
					break
				}
			}
		}
		if same {
			continue
		}
		if expanded == nil {
			expanded = append([]*Node(nil), mgmt.Children...)
		}
		expanded[i] = functionalZoneHostInboundBody15668(prop, children)
	}
	if expanded == nil {
		return mgmt
	}
	copy := *mgmt
	copy.Children = expanded
	return &copy
}

// functionalZoneHostInboundBody15668 returns the braced-equivalent HIB node
// after packedBodyChildren has moved its declared tail into child nodes.
// Keep the per-key quote/bracket provenance aligned with the remaining key.
func functionalZoneHostInboundBody15668(node *Node, children []*Node) *Node {
	copy := *node
	// Only truncate the packed Keys when expansion consumed them into
	// children; an unexpanded tail must keep Keys[1:] so
	// parseHostInboundNode records the unknown keyword (#18788).
	if len(children) > 0 && len(node.Keys) > 1 {
		copy.replaceKeys(
			node.Keys[:1],
			maskSlice(keyMask(node.KeysQuoted, len(node.Keys)), 0, 1),
			maskSlice(keyMask(node.KeysBracketed, len(node.Keys)), 0, 1),
			node.BracketedClosed,
		)
	}
	copy.Children = children
	copy.IsLeaf = false
	return &copy
}

func compileZones(node *Node, sec *SecurityConfig) error {
	// #15668: Junos's management functional zone compiles into the zone
	// named "management" through the SAME body compiler as a
	// security-zone, so its interfaces/host-inbound/screen/description
	// receive identical strict validation and tolerant quarantine. It is
	// compiled first; a literal `security-zone management` then merges
	// into the same ZoneConfig find-or-create (last-wins scalars, unioned
	// membership/host-inbound, #4818), never a second zone object.
	//
	// #16831: the functional arm also stamps ZoneConfig.Functional. The
	// literal security-zone arm never clears it: Junos models ONE
	// management zone, so a config carrying both spellings keeps the
	// functional (host-only) semantics for the merged zone.
	for _, mgmt := range managementFunctionalZoneInstances15668(node) {
		compileZoneBody15668(mgmt, "management", functionalZoneManagementSchema15668(), sec, true)
	}
	for _, inst := range bracketedGroupInstances8794(node.FindChildren("security-zone")) {
		compileZoneBody15668(inst.node, inst.name, securityZoneSchema9792(), sec, false)
	}
	// Keep authored bindings intact through P6b: strict membership checks
	// need them to preserve first-error priority, and tolerant conflict
	// detection needs every claimant before poisoned enforcement is removed.
	// clearDroppedEnforcementZoneBindings11575 performs the tolerant-path
	// clearing after all compiler gates have run.
	return nil
}

// compileZoneBody15668 compiles one zone body (a security-zone instance
// or the functional-zone management stanza, #15668) into
// sec.Zones[name], find-or-create. functional (#16831) is true only for
// the functional-zone arm and stamps ZoneConfig.Functional; the
// security-zone arm passes false and never clears a stamp the
// functional arm already made on the merged "management" zone.
//
// #4818: find-or-create by name rather than always allocating a fresh
// ZoneConfig. A hand-authored `load override` config can carry two
// literal `security-zone <name> { ... }` TOP-LEVEL sibling blocks — the
// hierarchical parser (parseStatements) keeps them as separate same-key
// siblings (it does not merge), so namedInstances yields TWO entries
// for the same zone name. The pre-fix unconditional
// `zone := &ZoneConfig{...}` + `sec.Zones[inst.name] = zone` let the
// second instance silently REPLACE the first, discarding its
// interfaces/host-inbound/address-book/description/screen/tcp-rst
// wholesale. This is the outer-instance analogue of the #4544 fix below,
// which already merges repeated host-inbound-traffic blocks WITHIN one
// instance — that fix is a no-op against a duplicate instance because it
// never runs on the first instance's properties once the whole
// ZoneConfig is replaced. Properties below now accumulate into the SAME
// zone across every sibling instance: Interfaces appends,
// HostInboundTraffic/InterfaceHostInbound merge via mergeHostInbound,
// AddressBook merges by name (find-or-create, same as
// parseAddressBookEntries already does for repeated address/address-set
// children — #4706). ScreenProfile, TCPRst, and Description are scalars
// with no natural union; they are last-wins across sibling instances
// (matches their existing last-wins behaviour across repeated properties
// WITHIN one instance).
func compileZoneBody15668(instNode *Node, instName string, schema *schemaNode, sec *SecurityConfig, functional bool) {
	zone := sec.Zones[instName]
	if zone == nil {
		zone = &ZoneConfig{Name: instName}
		sec.Zones[instName] = zone
	}
	if functional {
		zone.Functional = true
	}

	// #9792: a packed one-line run reaches this reader on the lenient path
	// (Store.Load / Store.SyncApply); expand it as #9235 does. Lenient path only.
	for _, prop := range expandResolvingRuns9792(instNode.Children, schema) {
		switch prop.Name() {
		case "interfaces":
			// #6525: iterate the NORMALIZED member nodes, not prop.Children
			// directly. The hierarchical COMPACT-LEAF spelling
			// `interfaces ge-0/0/1.0;` carries the member name on the
			// stanza's OWN Keys tail with nil Children, so a bare
			// `range prop.Children` ran the body ZERO times and the zone
			// compiled with no interfaces at all — silently, cleanly, and
			// with both strict zone-membership gates then passing
			// VACUOUSLY over the empty slice. zoneInterfaceMemberNodes
			// rewrites that shape onto the block shape this loop already
			// understands, so every spelling reaches the same body.
			for _, iface := range zoneInterfaceMemberNodes(prop) {
				// #5248: accumulate EVERY interface name this member node
				// carries, across all parser AST shapes, not just the first.
				// A bracketed flat-set / load-override membership list
				// `interfaces [ ge-0/0/0 ge-0/0/1 ]` arrives bracket-stripped
				// (the lexer drops `[`/`]`, #2419). Unlike a multi:true value
				// leaf — where the surplus tokens collapse onto ONE leaf's
				// Keys and firewallMatchValues recovers them — the schema
				// models the interface name as a WILDCARD container, so
				// SetPath NESTS each surplus token under the first member
				// (`interfaces -> ge-0/0/0(container) -> ge-0/0/1(leaf)`; a
				// 3+ list collapses the whole tail onto the deepest leaf's
				// Keys, e.g. `[b c]`). Reading only iface.Name() compiled just
				// the FIRST member and SILENTLY DROPPED the rest — a zone-
				// membership (security boundary) loss: the dropped interfaces
				// are left unmanaged / brought DOWN or evaluated against the
				// wrong zone, and their absence hid them from the strict
				// zone-interface-defined gate. zoneInterfaceMembers flattens
				// the nested chain so the hierarchical `{ a; b; }`, a single
				// `a`, and the bracketed `[ a b c ]` all yield every member.
				// #7031: FIRST-SEEN dedupe. Naming a member twice -- once
				// bare for membership, once as the head of a
				// host-inbound-traffic body -- is the ORDINARY way an
				// operator adds a member and then gives it an override, and
				// it is what `show configuration | display set` emits for a
				// zone that has both. It compiled to the member appearing
				// TWICE in zone.Interfaces, committing clean with no
				// warning, on master and on every tree measured in the
				// issue.
				//
				// Deduping here rather than at each consumer because the
				// duplicate has no meaning to preserve: zone membership is
				// a SET. The per-interface override map is already keyed by
				// name and merges (#4544/#4818), so the second mention has
				// always contributed nothing but the extra slice entry.
				//
				// First-seen order, not sorted: the slice order is what the
				// operator authored and several renderers show it verbatim.
				for _, member := range zoneInterfaceMembers(iface) {
					if !zoneHasInterface(zone, member) {
						zone.Interfaces = append(zone.Interfaces, member)
					}
				}
				// #3362: per-interface host-inbound-traffic override
				// (`interfaces <if> host-inbound-traffic { ... }`). Same
				// token grammar as the zone-level stanza; parsed by the
				// shared parseHostInboundNode so both shapes stay in lockstep.
				//
				// #4544/#4818: MERGE across ALL host-inbound-traffic blocks
				// under this interface (Junos merge semantics), not
				// FindChild (first-wins) and not a bare overwrite. A
				// hand-authored `load override` config can carry two
				// literal blocks under one interface — either as siblings
				// within one security-zone instance (#4544) or split
				// across two duplicate top-level security-zone instances
				// naming the same interface (#4818); the hierarchical
				// parser keeps all of them as separate same-key siblings —
				// it does NOT merge — so FindChild would read only the
				// first and a plain map assignment would drop whichever
				// instance's interface block ran first. Merge into
				// whatever is already recorded for this interface name.
				var hib *HostInboundTraffic
				// #15731: an apply-macro on this member's own Keys owns its
				// braced payload (#12835) — the parser attaches it as this
				// node's Children, so a `host-inbound-traffic ...` line
				// inside the macro body arrives here as a child. It is
				// opaque macro data, not an authored override: reading it
				// would mint a phantom InterfaceHostInbound whose unknown
				// tokens then hard-reject strict compilation. Skip the
				// HIB read entirely when apply-meta stops the member Keys
				// (mirrors zoneInterfaceMembers / zoneInterfaceMemberPackedTail).
				if _, macroOwned := zoneInterfaceKeysBeforeBody(iface); !macroOwned || !zoneInterfaceHasApplyMeta(iface) {
					for _, hn := range iface.FindChildren("host-inbound-traffic") {
						hib = mergeHostInbound(hib, parseHostInboundNode(hn))
					}
				}
				if hib != nil {
					if zone.InterfaceHostInbound == nil {
						zone.InterfaceHostInbound = make(map[string]*HostInboundTraffic)
					}
					// #6391: apply the override to every name this member
					// node's KEYS carry, and NEVER to its CHILDREN. That
					// distinction is the whole fix; the two shapes it
					// separates are NOT interchangeable:
					//
					//   Keys=[a b], no membership child
					//       `interfaces { [ a b ] { host-inbound {...} } }`
					//     A body authored ON a bracket membership — the
					//     operator's MULTI-MEMBER intent. Both a and b get it.
					//
					//   Keys=[a], child leaf Keys=[b]
					//       `set ... interfaces [ a b ]`
					//       `set ... interfaces a host-inbound-traffic ... ssh`
					//     SetPath descends the wildcard for the FIRST token and
					//     NESTS the bracket tail under it, then the second `set`
					//     REUSES that same `a` container — so `a` ends up
					//     carrying both the `b` membership leaf and the
					//     host-inbound body even though ssh is scoped to `a`
					//     ALONE. Fanning here is the #6389 regression: it opens
					//     ssh on `b`, which the operator never configured
					//     (admission is additive — host_inbound_view.go).
					//
					// NO `set`-authored config can reach the multi-key shape,
					// which is what makes keying on Keys safe rather than merely
					// convenient. The interface name is `schemaNode.wildcard`
					// with args:0, multi:false, compoundKey:false
					// (schema_security.go), so SetPath's
					// `nodeKeyCount = 1 + childSchema.args` (ast_edit.go:289 —
					// NOT the same-named local in schema_complete.go,
					// which is the completion walker and decides
					// nothing here) is ALWAYS 1 and its
					// container branch stores exactly one token; surplus bracket
					// tokens can only land on a child LEAF (which has no
					// host-inbound child, so it is never read here). A bracket
					// list is therefore len(Keys)==1 from `set` and len(Keys)>1
					// ONLY from a hierarchical parse (`load override`, a
					// hand-authored config file). Pinned by
					// TestHostInbound6391FlatSetNeverYieldsMultiKeyContainer.
					//
					// A nested extra membership under a bracket body
					// (`[ a b ] { c; host-inbound {...} }`) fans to a and b but
					// NOT c: c is a nested membership statement, not a bracket
					// sibling of the node the body was authored on. Deliberate
					// (#6391), pinned by
					// TestHostInbound6391BracketBodyNestedExtraMemberScope.
					//
					// cloneHostInbound per key: mergeHostInbound returns src
					// unchanged when dst is nil, so storing `hib` directly under
					// several keys would alias ONE value across the members and a
					// later in-place merge on one would surface on all of them.
					//
					// #6525: read the keys through zoneInterfaceMemberKeys
					// rather than iface.Keys directly. It is iface.Keys
					// TRUNCATED at the first body keyword, which is a no-op
					// for every shape that existed before (`set` never puts
					// a body keyword on Keys — it is always a child) and
					// stops the compact-leaf packed spelling
					// `interfaces a host-inbound-traffic ...` from keying
					// the override on its own body tokens.
					//
					// #7027, measured at b4ac34f10: this truncation is now a
					// BELT IN FRONT OF A GATE, not a load-bearing read. The
					// issue reports that reverting it to iface.Keys leaves
					// the whole pkg/config suite green and reads that as a
					// missing assertion. It is not missing — the two
					// expressions never DIFFER. Instrumenting this site to
					// print whenever len(truncated) != len(iface.Keys) and
					// running the full package (rc=0, 0 build errors, 0
					// failures) produced ZERO hits: no config in the corpus
					// reaches a member node whose Keys carry a body keyword.
					//
					// The spelling the truncation was written for is now
					// rejected earlier: #6735's packed-tail gate refuses
					// `interfaces a host-inbound-traffic <tail>` at commit
					// (validateZoneInterfacePackedTailStrict), and the one
					// remaining keyword-on-Keys spelling, the nested block
					// `interfaces { a host-inbound-traffic { ... } }`, does
					// not reach this branch at all — it compiles to the
					// member with NO override, which is a separate question
					// and not this one.
					//
					// So a regression test for the truncation would first
					// need a config that both differs AND commits, and the
					// sweep found none. Kept rather than deleted, and kept
					// with this note rather than dressed up as load-bearing:
					// if #6735's gate is ever narrowed, this belt becomes
					// live again, and the next reader should know the
					// dependency runs in that direction.
					for _, name := range zoneInterfaceMemberKeys(iface) {
						zone.InterfaceHostInbound[name] = mergeHostInbound(zone.InterfaceHostInbound[name], cloneHostInbound(hib))
					}
				}
			}
		case "screen":
			if len(prop.Keys) > 2 || len(prop.Children) > 0 {
				// #14343: screen is a leaf; surplus keys or a braced body
				// folded onto it (compact header) cannot be zone body.
				// Record as unknown so strict rejects and lenient
				// quarantines instead of silently dropping interfaces /
				// host-inbound / address-book carried in that body.
				recordUnknownSecurityZoneChild11575(zone, prop.Keys)
			} else {
				zone.ScreenProfile = nodeVal(prop)
				zone.ScreenProfileConfigured = true
			}
		case "host-inbound-traffic":
			// #4544: MERGE repeated zone-level host-inbound-traffic blocks
			// rather than overwrite (Junos merge semantics). This case
			// fires once per host-inbound-traffic child; `load override`
			// splices a raw hierarchical parse whose two literal blocks stay
			// as separate siblings, so a bare `=` assignment silently drops
			// every block but the last. Accumulate into the zone value.
			// #4818 extends this across duplicate top-level security-zone
			// instances too, since zone is now find-or-create.
			zone.HostInboundTraffic = mergeHostInbound(zone.HostInboundTraffic, parseHostInboundNode(prop))
		case "tcp-rst":
			// #13097/#13119: tcp-rst is an args:0 flag. Malformed
			// operands are not interpreted as "enable"; record them on
			// the existing strict-reject / tolerant-warning channel and
			// leave the flag unset.
			if len(prop.Keys) > 1 || len(prop.Children) > 0 {
				recordUnknownSecurityZoneChild11575(zone, prop.Keys)
			} else {
				zone.TCPRst = true
			}
		case "description":
			if len(prop.Keys) > 2 || len(prop.Children) > 0 {
				// #14343: same leaf-body guard as screen.
				recordUnknownSecurityZoneChild11575(zone, prop.Keys)
			} else {
				zone.Description = nodeVal(prop)
			}
		case "application-tracking", "source-identity-log", "enable-reverse-reroute", "unidirectional-session-refreshing":
			// #15670: presence flags. A malformed shape (operand/body)
			// is not interpreted as "enable" — poison like tcp-rst.
			if len(prop.Keys) > 1 || len(prop.Children) > 0 {
				recordUnknownSecurityZoneChild11575(zone, prop.Keys)
			} else {
				switch prop.Name() {
				case "application-tracking":
					zone.ApplicationTracking = true
				case "source-identity-log":
					zone.SourceIdentityLog = true
				case "enable-reverse-reroute":
					zone.EnableReverseReroute = true
				case "unidirectional-session-refreshing":
					zone.UnidirectionalRefresh = true
				}
			}
		case "advance-policy-based-routing-profile":
			if len(prop.Keys) != 2 || len(prop.Children) > 0 {
				recordUnknownSecurityZoneChild11575(zone, prop.Keys)
			} else {
				zone.AdvancePBRProfile = nodeVal(prop)
			}
		case "advanced-connection-tracking":
			if act, ok := parseAdvancedConnectionTracking15670(prop); ok {
				zone.AdvancedConnectionTracking = act
			} else {
				recordUnknownSecurityZoneChild11575(zone, prop.Keys)
			}
		case "white-list":
			// Junos: `white-list [ name ... ]` / `white-list { name; ... }` —
			// screen-bypass allowlist refs (#15670, #19199). Empty (no name),
			// empty tokens, or nested sub-blocks under a member are malformed
			// and poison the zone.
			var names []string
			bad := false
			for _, n := range prop.Keys[1:] {
				if n == "" {
					bad = true
					break
				}
				names = append(names, n)
			}
			if !bad {
				for _, ch := range prop.Children {
					if ch == nil || len(ch.Children) > 0 || !ch.IsLeaf || len(ch.Keys) != 1 || ch.Keys[0] == "" {
						bad = true
						break
					}
					names = append(names, ch.Keys[0])
				}
			}
			if len(names) == 0 {
				bad = true
			}
			if bad {
				recordUnknownSecurityZoneChild11575(zone, prop.Keys)
			} else {
				for _, n := range names {
					found := false
					for _, existing := range zone.WhiteList {
						if existing == n {
							found = true
							break
						}
					}
					if !found {
						zone.WhiteList = append(zone.WhiteList, n)
					}
				}
			}
		case "address-book":
			// #3061: zone-local address book. Same entry grammar as the
			// global book; resolved into the global book under
			// zone-qualified internal names later (resolveZoneLocalAddressBooks).
			// #4818: find-or-create rather than always allocating a fresh
			// AddressBook, so a second security-zone instance's
			// address-book block MERGES into the first's (by address/
			// address-set name, via parseAddressBookEntries's own
			// find-or-create — #4706) instead of replacing it outright.
			ab := zone.AddressBook
			if ab == nil {
				ab = &AddressBook{
					Addresses:   make(map[string]*Address),
					AddressSets: make(map[string]*AddressSet),
				}
				zone.AddressBook = ab
			}
			parseAddressBookEntries(prop, ab)
			if len(ab.UnknownBookEntries) > 0 {
				zone.DroppedEnforcementChild = true
			}
		default:
			recordUnknownSecurityZoneChild11575(zone, prop.Keys)
		}
	}
}

// parseAdvancedConnectionTracking15670 parses the zone-level
// `advanced-connection-tracking { mode ...; timeout ...;
// track-all-policies-to-this-zone; }` body (#15670). Any unknown child,
// malformed leaf, bad mode, or non-integer timeout returns ok=false so
// the caller poisons the zone (strict rejects via the unknown-child
// gate; tolerant quarantines) instead of silently dropping content.
func parseAdvancedConnectionTracking15670(prop *Node) (*AdvancedConnectionTracking, bool) {
	act := &AdvancedConnectionTracking{}
	if len(prop.Keys) > 1 {
		return nil, false
	}
	for _, child := range prop.Children {
		switch child.Name() {
		case "mode":
			if len(child.Keys) != 2 || len(child.Children) > 0 {
				return nil, false
			}
			mode := child.Keys[1]
			valid := false
			for _, m := range advancedConnectionTrackingModes15670 {
				if mode == m {
					valid = true
					break
				}
			}
			if !valid {
				return nil, false
			}
			act.Mode = mode
		case "timeout":
			if len(child.Keys) != 2 || len(child.Children) > 0 {
				return nil, false
			}
			n, err := strconv.Atoi(child.Keys[1])
			if err != nil || n < 0 {
				return nil, false
			}
			act.Timeout = n
		case "track-all-policies-to-this-zone":
			if len(child.Keys) > 1 || len(child.Children) > 0 {
				return nil, false
			}
			act.TrackAllPolicies = true
		default:
			return nil, false
		}
	}
	return act, true
}

// zoneInterfaceMembers flattens every interface name a `security-zone`
// `interfaces` member node carries, across BOTH parser AST shapes (#5248 — the
// zone-membership instance of the #2419 dual-shape class):
//
//   - hierarchical block  `interfaces { a; b; }`  → one child leaf per name,
//     each read at the top of the recursion (iface.Keys = ["a"], ["b"])
//   - single membership    `interfaces a`          → iface.Keys = ["a"]
//   - bracket list          `interfaces [ a b c ]`  → a NESTED chain, because the
//     schema models the interface name as a WILDCARD container (not a multi:true
//     leaf): `interfaces -> a(container) -> leaf Keys=["b","c"]`. The lexer strips
//     the brackets (#2419) so the flat-set path is [..., interfaces, a, b, c];
//     SetPath descends the wildcard for `a`, then — the interface-name node has
//     no wildcard of its own — collapses every remaining token onto ONE leaf
//     under `a` (ast_edit.go SetPath, the childSchema==nil tail).
//
// Reading only the member's Name() (Keys[0]) compiled just the first member and
// silently dropped the rest (#5248). Recursing the nested chain and reading every
// key at each level recovers all members. A `host-inbound-traffic` body under a
// member is NOT an interface name — it is compiled separately (#3362) and skipped
// here, whether it arrives as a CHILD node (every shape `set` can author, plus
// the ordinary hierarchical block) or, since #6525, as a token on the member's
// own Keys (the hierarchical PACKED spelling `a host-inbound-traffic
// system-services ssh`, which used to compile three phantom members).
//
// The caller passes MEMBER nodes, never the `interfaces` STANZA node — the
// Keys loop starts at index 0, which is a member name for a child but the
// stanza keyword `interfaces` for the stanza itself. Use
// zoneInterfaceMemberNodes to normalize a stanza into member nodes (#6525).
//
// This helper is for zone MEMBERSHIP ONLY. Do NOT reuse it to scope a
// per-interface host-inbound override: it recurses into CHILDREN, and a flat-set
// `interfaces [ a b ]` puts the sibling `b` in a child of `a` (see the nesting
// above) while a subsequent `set ... interfaces a host-inbound-traffic ...`
// reuses that same `a` container. Fanning an override across this member set
// therefore opens the service on `b` for a config that scoped it to `a` alone —
// the #6389 regression, closed unmerged. compileZones scopes the override on the
// member node's own KEYS instead (zoneInterfaceMemberKeys), which separates the
// two shapes (#6391).
func zoneInterfaceMembers(iface *Node) []string {
	// #7029: the node itself may BE a meta statement. At the call site the
	// member nodes come straight from zoneInterfaceMemberNodes, so
	// `apply-groups-except G;` arrives here as `iface`, not as a child — which
	// is why guarding only the child loop below left the reject in place.
	if zoneInterfaceApplyMetaKeyword(iface.Name()) {
		return nil
	}
	names, stopped := zoneInterfaceKeysBeforeBody(iface)
	if stopped {
		// A body keyword or apply-meta statement landed on this node's OWN
		// Keys. A body indicates the packed spelling
		// `<if> host-inbound-traffic system-services ssh` — everything from
		// that token on is the member's BODY, including this node's CHILDREN
		// (they are the body's contents, e.g. `system-services ssh`). Recursing
		// them would promote body keywords to phantom interface names (#6525).
		// The body itself is not compiled from this shape; that is the residual
		// tracked separately (see the helper doc below).
		return names
	}
	for _, child := range iface.Children {
		if zoneInterfaceBodyKeywords[child.Name()] {
			continue
		}
		// #7029: Junos permits apply-groups / apply-groups-except /
		// apply-macro at ANY point in the hierarchy, and ExpandGroups removes
		// only apply-groups -- the other two survive expansion as live nodes.
		// In the member slot they were read as interface NAMES, compiled as
		// phantom members, and the zone-interface-DEFINED gate then rejected
		// the commit:
		//
		//   REJECT security zone "Z" references interface
		//   "apply-groups-except", which is not defined under `interfaces`
		//
		// Fail-LOUD over-rejection, not a silent membership loss, but it
		// refuses a legal Junos config. zoneInterfaceNonMemberToken already
		// knew these three; this walk was the one place that did not ask it.
		if zoneInterfaceApplyMetaKeyword(child.Name()) {
			continue
		}
		names = append(names, zoneInterfaceMembers(child)...)
	}
	return names
}

// zoneInterfaceApplyMetaKeyword reports whether tok is one of the three Junos
// meta statements that may appear at any hierarchy point and are never an
// interface name (#7029).
//
// Deliberately NOT zoneInterfaceNonMemberToken, which is a superset: that one
// also covers the host-inbound body keywords, and the member walk already
// handles those through zoneInterfaceBodyKeywords with different semantics. A
// body keyword on the node's OWN Keys terminates the walk as a packed body; a
// meta keyword there terminates it as metadata, while a meta child is skipped.
// Widening the walk to the superset would conflate the two boundaries.
func zoneInterfaceApplyMetaKeyword(tok string) bool {
	switch tok {
	case "apply-groups", "apply-groups-except", "apply-macro":
		return true
	}
	return false
}

// zoneInterfaceHasApplyMeta reports whether an apply-meta keyword stops
// this member node's own Keys (vs a body keyword). #15731 helper for the
// macro-owned-payload guard in compileZones.
func zoneInterfaceHasApplyMeta(iface *Node) bool {
	for _, k := range iface.Keys {
		if k == "" {
			continue
		}
		if zoneInterfaceApplyMetaKeyword(k) {
			return true
		}
		if zoneInterfaceBodyKeywords[k] {
			return false
		}
	}
	return false
}

// zoneInterfaceBodyKeywords is the set of tokens that may legally appear UNDER a
// `security zones security-zone <z> interfaces <if>` member and are therefore
// part of the member's BODY — never a member NAME. It mirrors the schema: the
// interface-name wildcard's only child is `host-inbound-traffic`
// (schema_security.go). Keep the two in lockstep; a body keyword missing from
// this set is compiled as a phantom interface name, which then either fails the
// strict zone-interface-DEFINED gate (loud) or, on the tolerant path, lands in
// zone membership as an interface that does not exist (silent).
var zoneInterfaceBodyKeywords = map[string]bool{
	"host-inbound-traffic": true,
}

// zoneInterfaceKeysBeforeBody splits a member node's Keys at the first body
// keyword or apply-meta statement: it returns the interface names that precede
// it and whether a stopping statement was found. Empty keys are skipped.
//
// Before #6525 the caller read every key unconditionally. That is correct for
// every shape `set` can author (SetPath always makes `host-inbound-traffic` a
// CHILD node, never a Keys token) and for the ordinary hierarchical block, but
// the hierarchical PACKED spelling puts the body on Keys:
//
//	interfaces { ge-0/0/0.0 host-inbound-traffic system-services ssh; }
//	                        ^--------- body, not membership ---------^
//
// which compiled `host-inbound-traffic`, `system-services` and `ssh` as three
// phantom zone members. Truncating at the body keyword drops them. The packed
// body is NOT parsed into a per-interface override here — that is a separate
// gap in the same #2419 packed-body class, deliberately out of scope for #6525
// and filed on its own; the direction is fail-CLOSED (the override is absent, so
// the interface admits only what the zone-level stanza admits) rather than the
// fail-open a phantom membership would produce.
func zoneInterfaceKeysBeforeBody(iface *Node) (names []string, stopped bool) {
	for _, k := range iface.Keys {
		if k == "" {
			continue
		}
		if zoneInterfaceBodyKeywords[k] || zoneInterfaceApplyMetaKeyword(k) {
			// Meta statements on a packed member's Keys are not interface names;
			// neither are their arguments or an apply-macro body.
			return names, true
		}
		names = append(names, k)
	}
	return names, false
}

// zoneInterfaceMemberKeys returns the interface names a member node carries on
// its OWN Keys — iface.Keys truncated at the first body keyword and with empty
// keys dropped. This is the #6391 host-inbound override scope: the override
// applies to every name in the node's Keys and NEVER to its children. See the
// long comment at the override site in compileZones for why the two shapes it
// separates are not interchangeable.
func zoneInterfaceMemberKeys(iface *Node) []string {
	names, _ := zoneInterfaceKeysBeforeBody(iface)
	return names
}

// zoneInterfaceMemberNodes returns the MEMBER NODES of a `security zones
// security-zone <z> interfaces` stanza node, normalizing the hierarchical
// compact-leaf shape onto the block shape (#6525).
//
// The stanza reaches the compiler in two structurally different shapes:
//
//	BLOCK   `interfaces { a; b; }`  → Keys=["interfaces"], one child per member.
//	                                  `set` also always leaves the stanza node at
//	                                  Keys=["interfaces"] with its members under
//	                                  Children — but NOT necessarily one child
//	                                  each. A flat bracket list nests instead:
//	                                  `set ... interfaces [ a b c ]` gives
//	                                  `interfaces -> a(container) -> leaf
//	                                  Keys=["b","c"]` (SetPath descends the
//	                                  interface-name wildcard for `a`, then
//	                                  collapses the rest onto one leaf — see the
//	                                  zoneInterfaceMembers comment above).
//	                                  zoneInterfaceMembers RECURSES, so both are
//	                                  read correctly; only the stanza-level
//	                                  Keys tail distinguishes COMPACT from `set`.
//	                                  Shape pinned by
//	                                  TestZoneInterfaces6735FlatSetBracketNestsRatherThanFanning.
//	COMPACT `interfaces a;`         → Keys=["interfaces","a"], Children=nil
//	        `interfaces [ a b ];`   → Keys=["interfaces","a","b"], Children=nil
//	        `interfaces a { ... }`  → Keys=["interfaces","a"], Children=BODY
//
// In the COMPACT shape the member names are on the STANZA's own Keys tail and
// prop.Children — if present at all — holds the member's BODY, not more
// members. compileZones iterated prop.Children directly, so the compact shape
// ran the loop body zero times (member silently DROPPED, #6525) or, when a body
// was present, ran it once with the BODY node mistaken for a member (member
// dropped AND its body keywords compiled as phantom member names).
//
// Synthesizing one member node `Keys=prop.Keys[1:], Children=prop.Children`
// makes every compact spelling take the identical code path as its block
// equivalent, so membership, the #5248 bracket flatten and the #6391
// Keys-scoped host-inbound override all stay in ONE implementation. In
// particular the override still keys on the synthesized node's Keys, so
// `interfaces [ a b ] { host-inbound-traffic {...} }` fans to a and b (the
// multi-member intent of a body authored ON a bracket membership) while
// `interfaces a { host-inbound-traffic {...} b; }` scopes it to `a` alone —
// exactly what the block spellings of those two configs already did.
//
// Note prop.Keys[0] is the stanza keyword `interfaces` itself and is skipped;
// passing prop straight to zoneInterfaceMembers (whose Keys loop starts at
// index 0, correct for a CHILD) would compile a zone member literally named
// `interfaces`.
func zoneInterfaceMemberNodes(prop *Node) []*Node {
	if len(prop.Keys) > 1 {
		return []*Node{{Keys: prop.Keys[1:], Children: prop.Children}}
	}
	return prop.Children
}

// zoneInterfaceStanzaMembers returns every interface name an `interfaces`
// STANZA node contributes to zone membership, across every AST shape. It is
// exactly what compileZones accumulates for that stanza, factored out so the
// fail-closed gate (validateZoneInterfacesNonEmptyStrict) asks the COMPILER'S
// OWN reader whether the stanza named anything rather than re-deriving it — a
// second derivation is precisely how this defect class arises.
func zoneInterfaceStanzaMembers(prop *Node) []string {
	var names []string
	for _, iface := range zoneInterfaceMemberNodes(prop) {
		names = append(names, zoneInterfaceMembers(iface)...)
	}
	return names
}

// zoneInterfaceMemberPackedTail reports whether a member node carries a body
// keyword on its Keys with FURTHER TOKENS AFTER IT, and returns those trailing
// tokens. It is the detector behind validateZoneInterfacePackedTailStrict
// (#6735); it recurses exactly the nodes zoneInterfaceMembers recurses, so the
// gate and the truncator can never disagree about which nodes are members.
//
// The shape it finds is IRREDUCIBLY AMBIGUOUS. The lexer strips brackets
// (#2419), so these two statements parse to byte-identical Keys:
//
//	interfaces [ ge-0/0/0.0 host-inbound-traffic ge-0/0/1.0 ];
//	interfaces ge-0/0/0.0 host-inbound-traffic system-services ssh;
//
// The first is a bracket MEMBER LIST whose author expects both interfaces in
// the zone; the second is the PACKED BODY spelling whose author expects one
// member plus a host-inbound override. `zoneInterfaceKeysBeforeBody` truncates
// at the keyword, which silently discards the operator's intent in BOTH
// readings — the trailing member in the first, the whole override in the
// second. No amount of local cleverness distinguishes them, because the
// distinguishing punctuation is gone before the compiler sees the node.
//
// So this is not resolved by guessing; it is resolved by REFUSING. A statement
// whose two readings disagree about zone membership is rejected at commit and
// the operator rewrites it in the block spelling, which is unambiguous and
// fully supported:
//
//	interfaces { ge-0/0/0.0; ge-0/0/1.0; }                     // both members
//	interfaces { ge-0/0/0.0 { host-inbound-traffic {...} } }   // member + body
//
// Deliberate consequence, and the reason this is a REJECT rather than a
// warning: the packed-body spelling used to COMMIT, contributing membership
// while silently dropping the override (the fail-closed residual #6525 left
// open). Silently discarding an authored host-inbound directive is exactly the
// class of quiet security loss #6525 was opened for, so making it loud is the
// point rather than collateral. The tolerant load / peer-sync path still warns
// instead of rejecting (#1960 no-brick), where behavior is unchanged from
// before this gate.
//
// A body keyword with NOTHING after it (`interfaces a host-inbound-traffic;`)
// is NOT flagged: truncation loses nothing there, and rejecting it would be the
// #4191 over-rejection class. Neither is a WELL-FORMED body arriving as a CHILD
// node (`interfaces a { host-inbound-traffic {...} }`, and the bracket-list form
// `interfaces [ a b ] { host-inbound-traffic {...} }`) — those spellings are
// unambiguous and compile their override correctly today.
//
// A keyword arriving as a child node is NOT automatically safe, though, and
// assuming it was is the #6735 escape this function was extended to close. The
// `set` CLI reaches the ambiguous shape by DESCENT rather than by a Keys tail:
// `host-inbound-traffic` is a schema child of the interface-name wildcard, so
//
//	set ... interfaces [ ge-0/0/0.0 host-inbound-traffic ge-0/0/1.0 ]
//
// parks `ge-0/0/1.0` in a leaf UNDER the keyword node instead of collapsing it
// onto one Keys slice. Both this detector and zoneInterfaceMembers skipped
// keyword children by name, so they agreed — and the statement committed with
// ge-0/0/1.0 dropped. The child arm now asks
// zoneInterfaceHostInboundStrayTokens whether the keyword's subtree holds
// anything that cannot be body content, which is exactly the dropped-member set.
func zoneInterfaceMemberPackedTail(iface *Node) (keyword string, tail []string, found bool) {
	for i, k := range iface.Keys {
		if k == "" {
			continue
		}
		if zoneInterfaceApplyMetaKeyword(k) {
			// Meta BEFORE any body keyword owns the remaining tokens
			// (apply-macro body) — not member evidence. Meta AFTER a body
			// keyword is an ordinary tail token: it must not void the
			// packed-tail signal for stray members preceding it (#12835
			// review B1).
			return "", nil, false
		}
		if !zoneInterfaceBodyKeywords[k] {
			continue
		}
		for _, rest := range iface.Keys[i+1:] {
			if rest != "" {
				tail = append(tail, rest)
			}
		}
		if len(tail) > 0 {
			// This node's CHILDREN are the body, not members, so the recursion
			// below must not descend them — mirroring zoneInterfaceMembers,
			// which returns as soon as hasBody is true. The matched keyword is
			// returned rather than re-derived by the caller, so adding a second
			// entry to zoneInterfaceBodyKeywords cannot leave the reject naming
			// the wrong token.
			return k, tail, true
		}
		// Nothing follows the keyword ON KEYS, but the keyword's own CHILDREN
		// may still carry dropped member tokens (#6735 secondary escape). That
		// is the shape `set` produces whenever the keyword is the token
		// immediately after the first bracket token, e.g.
		//
		//	set ... interfaces [ host-inbound-traffic ge-0/0/1.0 ]
		//	  interfaces -> host-inbound-traffic -> leaf Keys=["ge-0/0/1.0"]
		//
		// Returning here without looking would let that statement commit with
		// ge-0/0/1.0 silently dropped. Only tokens that cannot be BODY content
		// count — see zoneInterfaceHostInboundStrayTokens.
		if stray := zoneInterfaceHostInboundStrayTokens(iface); len(stray) > 0 {
			return k, stray, true
		}
		return k, nil, false
	}
	for _, child := range iface.Children {
		if zoneInterfaceApplyMetaKeyword(child.Name()) {
			continue
		}
		if zoneInterfaceBodyKeywords[child.Name()] {
			// The keyword arrived as a CHILD NODE rather than on this node's
			// Keys. Its own subtree is the member's BODY — except for tokens
			// that cannot be body content, which are dropped members `SetPath`
			// parked under the keyword (#6735 B1, the flat-set/`set` ingest of
			// the headline statement `interfaces [ a host-inbound-traffic b ]`).
			// Skipping the node outright — what this loop did before #6735 —
			// is what let that statement commit with `b` silently dropped.
			if stray := zoneInterfaceHostInboundStrayTokens(child); len(stray) > 0 {
				return child.Name(), stray, true
			}
			continue
		}
		if kw, tail, ok := zoneInterfaceMemberPackedTail(child); ok {
			return kw, tail, true
		}
	}
	return "", nil, false
}

// zoneInterfaceHostInboundBodyKeywords is the set of tokens that may legally
// appear directly UNDER a `host-inbound-traffic` node. It is DERIVED from the
// schema factory the grammar itself uses (hostInboundSchemaChildren in
// schema_security.go) rather than restated, because a divergence between the two
// is always a bug: a body keyword missing here is read as a dropped member and
// hard-rejected at commit (a false reject on a legitimate override), and a
// non-body token silently added there would be read as body and dropped. There
// is no legitimate reason for the two to differ, so they share one source.
var zoneInterfaceHostInboundBodyKeywords = func() map[string]bool {
	m := make(map[string]bool, len(hostInboundSchemaChildren()))
	for name := range hostInboundSchemaChildren() {
		m[name] = true
	}
	return m
}()

// zoneInterfaceHostInboundStrayTokens returns the tokens a `host-inbound-traffic`
// KEYWORD NODE carries that cannot be host-inbound BODY content — i.e. the
// interface names the compiler drops on the floor (#6735).
//
// The keyword node is reached two ways, and both are lossy in the same way:
//
//	interfaces { a { host-inbound-traffic b; } }   -> keyword node Keys=[kw, b]
//	set ... interfaces [ a host-inbound-traffic b ] -> keyword node Keys=[kw],
//	                                                   child leaf Keys=[b]
//
// The second is the `set`/flat-set ingest of the exact statement #6735 is built
// around. `SetPath` DESCENDS `host-inbound-traffic` (schema_security.go declares
// it as a named child of the interface-name wildcard) instead of collapsing the
// bracket tail onto one leaf, so the trailing member parks UNDER the keyword
// where both the truncator and the pre-#6735 detector skipped it by name. The
// operator got a commit, a zone missing an interface, and no diagnostic.
//
// A token is stray only if it cannot be body content:
//
//   - the Keys tail is body if its FIRST token is a legal body keyword
//     (`host-inbound-traffic system-services ssh` — the packed body, whose
//     override is a separate pre-existing gap, deliberately not made loud here);
//     otherwise every token in it is a dropped member.
//   - a CHILD is body if its name is a legal body keyword; otherwise every token
//     in its subtree is dropped.
//
// Anything else — a keyword with nothing under it at all
// (`interfaces a host-inbound-traffic;`), or a well-formed nested body
// (`host-inbound-traffic { system-services ssh; }`) — yields no stray tokens and
// therefore no reject, which keeps the #4191 over-rejection carve-out intact.
func zoneInterfaceHostInboundStrayTokens(kw *Node) []string {
	var stray []string
	var tail []string
	seenKeyword := false
	for _, k := range kw.Keys {
		if k == "" {
			continue
		}
		if !seenKeyword {
			if zoneInterfaceBodyKeywords[k] {
				seenKeyword = true
			}
			continue
		}
		tail = append(tail, k)
	}
	if len(tail) > 0 && !zoneInterfaceNonMemberToken(tail[0]) {
		stray = append(stray, tail...)
	}
	for _, child := range kw.Children {
		if zoneInterfaceNonMemberToken(child.Name()) {
			continue
		}
		stray = append(stray, zoneInterfaceNodeTokens(child)...)
	}
	return stray
}

// zoneInterfaceNonMemberToken reports whether a token appearing under a
// `host-inbound-traffic` node is something OTHER than a dropped interface name:
// either legitimate body content, or one of the Junos statements that may
// appear at ANY point in the hierarchy and never denote content.
//
// The second class is not optional. `apply-groups-except` and `apply-macro`
// SURVIVE group expansion as live nodes (ExpandGroups removes only
// `apply-groups`, ast_groups.go), so they reach this gate verbatim. Treating one
// as a dropped member hard-rejects a legitimate config at commit — measured:
// `host-inbound-traffic { apply-groups-except G; system-services ping; }`
// rejected with "followed by apply-groups-except G". `apply-groups` is listed
// too so the set does not depend on expansion having run, which the tolerant
// display paths do not guarantee. Same three keywords, and the same reason, as
// nonInterfaceIfKeyword in dup_named_blocks.go.
func zoneInterfaceNonMemberToken(tok string) bool {
	if zoneInterfaceHostInboundBodyKeywords[tok] {
		return true
	}
	switch tok {
	case "apply-groups", "apply-groups-except", "apply-macro":
		return true
	}
	return false
}

// zoneInterfaceNodeTokens flattens every non-empty token a node subtree carries,
// in source order: its own Keys followed by each child's tokens. It is how a
// dropped member that `SetPath` nested several levels deep is named back to the
// operator instead of rendered as its first token alone.
func zoneInterfaceNodeTokens(n *Node) []string {
	var toks []string
	for _, k := range n.Keys {
		if k != "" {
			toks = append(toks, k)
		}
	}
	for _, child := range n.Children {
		toks = append(toks, zoneInterfaceNodeTokens(child)...)
	}
	return toks
}

// zoneInterfaceStanzaPackedTail is the stanza-level entry point for
// zoneInterfaceMemberPackedTail, normalizing the stanza into member nodes the
// same way zoneInterfaceStanzaMembers does (#6735).
func zoneInterfaceStanzaPackedTail(prop *Node) (keyword string, tail []string, found bool) {
	for _, iface := range zoneInterfaceMemberNodes(prop) {
		if kw, tail, ok := zoneInterfaceMemberPackedTail(iface); ok {
			return kw, tail, true
		}
	}
	return "", nil, false
}

// zoneHasInterface reports whether the zone already lists this member.
//
// #7031: zone membership is a SET, but it is stored as a slice because the
// authored order is operator-visible in several renderers. A linear scan is
// right at this size -- a zone's member list is a handful of names, and a map
// would have to be built and thrown away per zone per compile.
func zoneHasInterface(zone *ZoneConfig, member string) bool {
	for _, have := range zone.Interfaces {
		if have == member {
			return true
		}
	}
	return false
}
