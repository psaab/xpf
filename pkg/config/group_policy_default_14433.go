package config

// #14433 / #19331: statement-level `then` supports both terminal arms
// (accept | reject) and modifiers (`next-hop`, `local-preference`, `metric`,
// `metric-type`, `community`, `as-path-prepend`, `origin`, `load-balance`,
// `next term`/`next policy`). Packed statement-level `then` runs (e.g.
// `then accept local-preference 200;`, `then local-preference 100 metric 50;`,
// `then accept from protocol bgp;`) would otherwise collide at the single
// `then` leaf key under mergeNodes' inline-wins override, dropping either
// group arms/modifiers/trailing clauses or inverting inline-wins precedence.
// Expanding packed statement-level `then` runs on both destination peers and
// source nodes into individual child nodes (via expandFlatRun against
// policyStatementThenSchema8939(), preserving trailing `from`/`to` clauses)
// lets mergeNodes' container recursion merge every action with exact inline-wins
// precedence while keeping distinct accept/reject arms (#14433), conflicting
// `next` clauses (#15259/#11780), and illegal `from`/`to` clauses (#11779)
// visible to the compiler gates.

// isPolicyStatementThen14433 matches a statement-level `then` node:
// its parent (ancestorPath tail) is a policy-statement instance.
func isPolicyStatementThen14433(ancestorPath [][]string, n *Node) bool {
	if n == nil || len(n.Keys) == 0 || n.Keys[0] != "then" || len(ancestorPath) == 0 {
		return false
	}
	parentKeys := ancestorPath[len(ancestorPath)-1]
	if len(parentKeys) < 2 || parentKeys[0] != "policy-statement" {
		return false
	}
	parent := schemaAtAncestorPath(ancestorPath)
	if parent == nil {
		return false
	}
	stmt := resolveSchemaChild(schemaPolicyOptions, "policy-statement")
	if stmt == nil {
		return false
	}
	return resolveSchemaChild(parent, "then") == stmt.children["then"]
}

// policyStatementThenPeer14433 returns the same-keyed `then` peer in
// dst (leaf or container spelling) when src is statement-level.
func policyStatementThenPeer14433(ancestorPath [][]string, dst []*Node, src *Node) *Node {
	if !isPolicyStatementThen14433(ancestorPath, src) {
		return nil
	}
	for _, d := range dst {
		if d != nil && len(d.Keys) > 0 && d.Keys[0] == "then" {
			return d
		}
	}
	return nil
}

// splitPolicyStatementThenFromTo19331 splits an unquoted, unbracketed trailing
// `from` or `to` clause off a statement-level `then` child node so an inline
// peer sharing the leading action keyword (e.g. inline `then accept;` vs group
// `then accept from protocol bgp;`) cannot suppress the illegal `from`/`to`
// clause during container merge. A `community` operand literally named `from`
// or `to` is preserved intact.
func splitPolicyStatementThenFromTo19331(n *Node) []*Node {
	if n == nil || len(n.Keys) < 2 {
		return []*Node{n}
	}
	actions := policyStatementThenSchema8939()
	if actions == nil {
		return []*Node{n}
	}
	owner, operands := "", 0
	splitAt := -1
	for j := 0; j < len(n.Keys); j++ {
		if j == 0 {
			if action := actions.children[n.Keys[0]]; action != nil {
				owner, operands = n.Keys[0], action.args
				if n.Keys[0] == "community" && 1 < len(n.Keys) {
					switch n.Keys[1] {
					case "add", "delete", "set":
						operands++
					}
				}
			}
			continue
		}
		operand := operands > 0
		if operand {
			operands--
		}
		if n.Keys[j] == "from" || n.Keys[j] == "to" {
			if n.KeyBracketed(j) {
				continue
			}
			if operand && owner == "community" {
				continue
			}
			if operand && n.KeyQuoted(j) {
				continue
			}
			splitAt = j
			break
		}
		if !operand {
			if action := actions.children[n.Keys[j]]; action != nil {
				owner, operands = n.Keys[j], action.args
				if n.Keys[j] == "community" && j+1 < len(n.Keys) {
					switch n.Keys[j+1] {
					case "add", "delete", "set":
						operands++
					}
				}
			}
		}
	}
	if splitAt <= 0 {
		return []*Node{n}
	}
	quoted := keyMask(n.KeysQuoted, len(n.Keys))
	bracketed := keyMask(n.KeysBracketed, len(n.Keys))
	head := &Node{
		Keys:            append([]string(nil), n.Keys[:splitAt]...),
		KeysQuoted:      maskSlice(quoted, 0, splitAt),
		KeysBracketed:   maskSlice(bracketed, 0, splitAt),
		BracketedClosed: n.BracketedClosed,
		IsLeaf:          true,
		Annotation:      n.Annotation,
		Inactive:        n.Inactive,
		InheritedFrom:   n.InheritedFrom,
		Line:            n.Line,
		Column:          n.Column,
		fromGroups:      append([]string(nil), n.fromGroups...),
	}
	tail := &Node{
		Keys:            append([]string(nil), n.Keys[splitAt:]...),
		KeysQuoted:      maskSlice(quoted, splitAt, len(n.Keys)),
		KeysBracketed:   maskSlice(bracketed, splitAt, len(n.Keys)),
		BracketedClosed: n.BracketedClosed,
		IsLeaf:          len(n.Children) == 0,
		Children:        n.Children,
		Annotation:      n.Annotation,
		Inactive:        n.Inactive,
		InheritedFrom:   n.InheritedFrom,
		Line:            n.Line,
		Column:          n.Column,
		fromGroups:      append([]string(nil), n.fromGroups...),
	}
	return []*Node{head, tail}
}

// expandPolicyStatementThenChildren19331 expands a statement-level `then` node's
// packed keys (Keys[1:]) and child flat runs into individual child nodes via
// expandFlatRun against policyStatementThenSchema8939(), preserving provenance
// and splitting trailing `from`/`to` clauses onto sibling children.
func expandPolicyStatementThenChildren19331(node *Node) []*Node {
	if node == nil {
		return nil
	}
	thenSchema := policyStatementThenSchema8939()
	var raw []*Node
	if len(node.Keys) > 1 {
		keys := node.Keys
		quoted := keyMask(node.KeysQuoted, len(keys))
		bracketed := keyMask(node.KeysBracketed, len(keys))
		raw = append(raw, &Node{
			Keys:            append([]string(nil), keys[1:]...),
			KeysQuoted:      maskSlice(quoted, 1, len(keys)),
			KeysBracketed:   maskSlice(bracketed, 1, len(keys)),
			BracketedClosed: node.BracketedClosed,
			IsLeaf:          true,
			Annotation:      node.Annotation,
			Inactive:        node.Inactive,
			InheritedFrom:   node.InheritedFrom,
			Line:            node.Line,
			Column:          node.Column,
			fromGroups:      append([]string(nil), node.fromGroups...),
		})
	}
	raw = append(raw, node.Children...)
	var out []*Node
	for _, item := range raw {
		if item == nil {
			continue
		}
		expanded := expandFlatRun([]*Node{item}, thenSchema)
		for _, seg := range expanded {
			if seg == nil {
				continue
			}
			if seg != item {
				if seg.InheritedFrom == "" {
					seg.InheritedFrom = item.InheritedFrom
				}
				if len(seg.fromGroups) == 0 && len(item.fromGroups) > 0 {
					seg.fromGroups = append([]string(nil), item.fromGroups...)
				}
			}
			out = append(out, splitPolicyStatementThenFromTo19331(seg)...)
		}
	}
	return out
}

// expandPolicyStatementThenInPlace19331 promotes a statement-level `then` node
// to a container and splits any packed keys / child flat runs into individual
// child nodes so mergeNodes' container recursion can merge every action cleanly.
func expandPolicyStatementThenInPlace19331(node *Node) {
	if node == nil {
		return
	}
	children := expandPolicyStatementThenChildren19331(node)
	node.IsLeaf = false
	if len(node.Keys) > 1 {
		quoted := keyMask(node.KeysQuoted, len(node.Keys))
		bracketed := keyMask(node.KeysBracketed, len(node.Keys))
		node.replaceKeys([]string{"then"},
			maskSlice(quoted, 0, 1),
			maskSlice(bracketed, 0, 1),
			node.BracketedClosed)
	}
	node.Children = children
}

// expandPolicyStatementThenPeers19331 expands every statement-level `then` node
// in dst in place so sameKeyedContainers9802 and receivingContainer9802 see
// every authored action as an individual child leaf.
func expandPolicyStatementThenPeers19331(dst []*Node) {
	for _, d := range dst {
		if d != nil && len(d.Keys) > 0 && d.Keys[0] == "then" {
			expandPolicyStatementThenInPlace19331(d)
		}
	}
}

// synthesizeExpandedPolicyStatementThen19331 returns a container copy of src
// whose packed keys and child flat runs have been split into individual child
// nodes, without mutating src.
func synthesizeExpandedPolicyStatementThen19331(src *Node) *Node {
	if src == nil {
		return nil
	}
	quoted := keyMask(src.KeysQuoted, len(src.Keys))
	bracketed := keyMask(src.KeysBracketed, len(src.Keys))
	return &Node{
		Keys:            []string{"then"},
		KeysQuoted:      maskSlice(quoted, 0, 1),
		KeysBracketed:   maskSlice(bracketed, 0, 1),
		BracketedClosed: src.BracketedClosed,
		IsLeaf:          false,
		Children:        expandPolicyStatementThenChildren19331(src),
		Annotation:      src.Annotation,
		Inactive:        src.Inactive,
		InheritedFrom:   src.InheritedFrom,
		Line:            src.Line,
		Column:          src.Column,
		fromGroups:      append([]string(nil), src.fromGroups...),
	}
}
