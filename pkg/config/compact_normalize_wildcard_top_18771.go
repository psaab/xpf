package config

// normalizeElidedWildcardContainer18771 rewrites a brace-elided wildcard
// container node (`<container> <instance-name> <tail...>`) into the braced
// shape (`<container> { <instance-name> <tail...>; }`), mirroring
// normalizeElidedInterface15062 (#15062) for the other wildcard-named
// containers whose two-level brace-elision spellings cannot be expressed as a
// static `(container, head)` pair in compactNormalizeInScope (#8879/#8921):
//
//   - `routing-instances <ri> ...` -> peeled into `routing-instances { <ri> ... }`,
//     after which the recursive walk invokes normalizeElidedRoutingInstance9620
//     for packed tails and validates/compiles braced bodies under `<ri>` (#19422).
//   - `bridge-domains <bd> <stmt...>;` -> peeled into `bridge-domains { <bd> <stmt...>; }`,
//     after which SchemaValidate (`packedTail: true`) and compileBridgeDomains
//     (`packedBody`) validate and compile the packed domain body identically to
//     the braced spelling.
//   - `security { address-book <book> <stmt...>; }` (excluding declared child
//     `global`, which the ordinary scope fold handles) -> peeled into
//     `address-book { <book> <stmt...>; }`, after which the #19203 named-book
//     normalization path splits and folds its statements identically to braced.
//
// Apply statements (`apply-groups`, `apply-groups-except`, `apply-macro`) and
// bare valueless leaves (`<container> <name>;` with no body and no tail past
// the instance name) are never rewritten. KeysQuoted / KeysBracketed move with
// the peeled tokens so per-key provenance stays aligned (#8921).
func normalizeElidedWildcardContainer18771(node *Node, skipNamedChild string) int {
	if node == nil || len(node.Keys) < 2 {
		return 0
	}
	if isApplyStatementKeyword(node.Keys[1]) {
		return 0
	}
	if skipNamedChild != "" && node.Keys[1] == skipNamedChild {
		return 0
	}
	if node.IsLeaf && len(node.Children) == 0 && len(node.Keys) == 2 {
		return 0
	}
	return peelWildcardContainerNode18771(node)
}

// peelWildcardContainerNode18771 moves node.Keys[1:] (and its per-key
// quote/bracket masks, body children, and leaf state) into a single child node
// under node.Keys[:1], leaving node as a non-leaf container (#18771/#19422).
func peelWildcardContainerNode18771(node *Node) int {
	quoted := keyMask(node.KeysQuoted, len(node.Keys))
	bracketed := keyMask(node.KeysBracketed, len(node.Keys))
	bracketedClosed := node.BracketedClosed

	inst := &Node{
		Keys:          append([]string(nil), node.Keys[1:]...),
		Line:          node.Line,
		Column:        node.Column,
		InheritedFrom: node.InheritedFrom,
	}
	inst.setKeysQuoted(maskSlice(quoted, 1, len(node.Keys)))
	inst.setKeysBracketed(maskSlice(bracketed, 1, len(node.Keys)), bracketedClosed)
	if len(node.Children) > 0 {
		inst.Children = node.Children
		inst.IsLeaf = false
	} else if node.IsLeaf {
		inst.IsLeaf = true
	}

	node.replaceKeys(node.Keys[:1],
		maskSlice(quoted, 0, 1),
		maskSlice(bracketed, 0, 1), bracketedClosed)
	node.Children = []*Node{inst}
	node.IsLeaf = false
	return 1
}

// normalizeElidedRoutingInstancesContainer19422 rewrites a brace-elided
// top-level (or group-body) `routing-instances <ri> ...` node into the
// canonical braced shape `routing-instances { <ri> ... }` (#19422).
//
// Both the packed one-line form (`len(node.Keys) > 2`, #18771 Slice C) and
// the braced top-level elided form (`routing-instances ri1 { ... }`) fold so
// downstream normalization, duplicate container merging, strict #9323
// validation, and compileRoutingInstances never promote body keywords
// (`instance-type`, `interface`, `routing-options`, ...) into phantom VRFs.
//
// Braced apply-statement roots (`routing-instances apply-macro M { ... }`,
// `routing-instances apply-groups { ... }`, `routing-instances
// apply-groups-except { ... }`) also peel into `routing-instances { <apply>
// ... }` so downstream walkers resolve `<apply>` through applyStatementSchema
// instead of treating its children as routing instances; leaf apply forms
// (`routing-instances apply-groups G;`) stay unpeeled.
//
// Preserves the #9657 named container root shape
// (`routing-instances extra { apply-groups-except G; ri7 { instance-type ...; } }`),
// where `apply-groups-except` sits beside nested sub-instance stanzas and
// there are no direct routing-instance property keywords.
func normalizeElidedRoutingInstancesContainer19422(node *Node) int {
	if node == nil || len(node.Keys) < 2 {
		return 0
	}
	if isApplyStatementKeyword(node.Keys[1]) {
		if node.IsLeaf {
			return 0
		}
		return peelWildcardContainerNode18771(node)
	}
	if len(node.Keys) == 2 && !node.IsLeaf && isNamedRoutingInstancesRoot19422(node) {
		return 0
	}
	return normalizeElidedWildcardContainer18771(node, "")
}

// isNamedRoutingInstancesRoot19422 reports whether a two-key braced
// `routing-instances <tok> { ... }` node is a named container root carrying
// `apply-groups-except` alongside nested routing-instance stanzas (#9657)
// rather than a brace-elided routing instance.
func isNamedRoutingInstancesRoot19422(node *Node) bool {
	if node == nil || len(node.Children) == 0 ||
		schemaRoutingInstances == nil || schemaRoutingInstances.wildcard == nil {
		return false
	}
	riKeywords := schemaRoutingInstances.wildcard.children
	hasApplyExcept := false
	hasSubInstance := false
	for _, ch := range node.Children {
		if ch == nil || len(ch.Keys) == 0 {
			continue
		}
		if isApplyStatementNode(ch) {
			if ch.Keys[0] == "apply-groups-except" {
				hasApplyExcept = true
			}
			continue
		}
		kw := ch.Keys[0]
		if riKeywords[kw] != nil || kw == "instance-import" || kw == "instance-export" {
			return false
		}
		if !isNestedRoutingInstanceStanza19422(ch, riKeywords) {
			return false
		}
		hasSubInstance = true
	}
	return hasApplyExcept && hasSubInstance
}

// isNestedRoutingInstanceStanza19422 reports whether ch is a braced child
// stanza (`<name> { instance-type ...; }`) whose children are exclusively
// routing-instance properties or apply statements and include `instance-type`.
func isNestedRoutingInstanceStanza19422(ch *Node, riKeywords map[string]*schemaNode) bool {
	if ch == nil || ch.IsLeaf || len(ch.Keys) != 1 || len(ch.Children) == 0 {
		return false
	}
	hasInstanceType := false
	for _, grand := range ch.Children {
		if grand == nil || len(grand.Keys) == 0 {
			continue
		}
		if isApplyStatementNode(grand) {
			continue
		}
		if riKeywords[grand.Keys[0]] == nil {
			return false
		}
		if grand.Keys[0] == "instance-type" {
			hasInstanceType = true
		}
	}
	return hasInstanceType
}
