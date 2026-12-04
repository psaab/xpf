package config

// normalizeElidedWildcardContainer18771 rewrites a brace-elided wildcard
// container node (`<container> <instance-name> <tail...>`) into the braced
// shape (`<container> { <instance-name> <tail...>; }`), mirroring
// normalizeElidedInterface15062 (#15062) for the other wildcard-named
// containers whose two-level brace-elision spellings cannot be expressed as a
// static `(container, head)` pair in compactNormalizeInScope (#8879/#8921):
//
//   - `routing-instances <ri> <stmt...>;` -> peeled into `routing-instances { <ri> <stmt...>; }`,
//     after which the recursive walk invokes normalizeElidedRoutingInstance9620.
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
