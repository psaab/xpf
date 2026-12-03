package config

// normalizeElidedBGPMultihop19201 folds an elided `bgp multihop ...` statement
// (carrying either a braced body like `protocols bgp multihop { ttl 3; }` or a
// packed tail like `protocols bgp multihop ttl 3;`) into `bgp { multihop ... }`
// before validation, duplicate-block merge, group expansion, and compilation.
//
// #19201: `(bgp, multihop)` is not a plain compact-normalizer scope admission
// because the #8690 scope rule admits only pairs whose un-normalized spelling
// compiles to EMPTY, whereas `protocols bgp multihop { ttl 3; }` was partly
// read (dropping `{ ttl 3; }` and falling back to bare-multihop TTL 64).
// Folding `bgp multihop` here (alongside the duplicate-block body-attachment
// fix in dup_block_merge_9023.go) keeps `{ ttl N; }` attached to `multihop`
// through SchemaValidate (so out-of-range TTLs and refused `no-nexthop-change`
// are rejected identically to the braced spelling), group expansion, and
// compileProtocols across both default and routing-instance BGP.
func normalizeElidedBGPMultihop19201(node *Node) int {
	if node == nil || len(node.Keys) < 2 || node.Keys[0] != "bgp" || node.Keys[1] != "multihop" {
		return 0
	}
	quoted := keyMask(node.KeysQuoted, len(node.Keys))
	bracketed := keyMask(node.KeysBracketed, len(node.Keys))
	closed := node.BracketedClosed
	child := &Node{
		Keys:     append([]string(nil), node.Keys[1:]...),
		Line:     node.Line,
		Column:   node.Column,
		Children: node.Children,
		IsLeaf:   len(node.Children) == 0,
	}
	child.setKeysQuoted(maskSlice(quoted, 1, len(node.Keys)))
	child.setKeysBracketed(maskSlice(bracketed, 1, len(node.Keys)), closed)
	node.replaceKeys(
		node.Keys[:1],
		maskSlice(quoted, 0, 1),
		maskSlice(bracketed, 0, 1),
		closed,
	)
	node.Children = []*Node{child}
	node.IsLeaf = false
	return 1
}
