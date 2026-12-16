package config

import "strings"

// compoundMultiLeafItem represents one atomic member span within a compound
// multi-value leaf's Keys[1:] (#20118). Independent sibling values occupy
// 1-token spans (`[22]`, `[PL1]`, `[all]`), while modifier-bound values stay
// attached to their modifiers (`[20000, to, 20003]`, `[PL2, except]`,
// `[10.0.0.0/8, restrict]`). Editing operates per item so an independent
// neighbor is never silently deleted or toggled when another item is targeted,
// and a modifier keyword is never orphaned or matched on its own.
type compoundMultiLeafItem struct {
	start int      // inclusive index in n.Keys (>= 1)
	end   int      // exclusive index in n.Keys (<= len(n.Keys))
	vals  []string // matchable value tokens within this span
}

func (it compoundMultiLeafItem) matches(set map[string]bool) bool {
	for _, v := range it.vals {
		if set[v] {
			return true
		}
	}
	return false
}

// compoundMultiLeafItems20118 classifies whether n is a compound multi-value
// leaf and partitions Keys[1:] into atomic editable item spans (#20118).
// Whole-node atomic forms (packed sibling statements, inline valueList
// modifiers, packedValueSibling, archive-sites password, community
// add/delete/set) yield a single item spanning Keys[1:]. Sequence forms
// (`except`, SNMP `restrict`, inline `to` ranges) yield one item per
// independent member or modifier-bound span.
func compoundMultiLeafItems20118(n *Node, parentSchema, childSchema *schemaNode) (bool, []compoundMultiLeafItem) {
	if n == nil || childSchema == nil || len(n.Keys) < 3 {
		return false, nil
	}
	// Packed sibling statement on the same line (`targets 10.0.0.1 version v2;`).
	if sibIdx := firstPackedSiblingIndex(n, parentSchema); sibIdx >= 0 {
		return true, []compoundMultiLeafItem{{start: 1, end: len(n.Keys), vals: n.Keys[1:sibIdx]}}
	}
	// Compact/elided valueList leaf with inline modifier child(ren)
	// (`next-hop fe80::1 interface reth0.50;`, `server 1.1.1.1 prefer;`,
	// `interface ge-0/0/0.0 exclude;`).
	if childSchema.valueList {
		for j := 2; j < len(n.Keys); j++ {
			if !n.KeyBracketed(j) && !n.KeyQuoted(j) && resolveSchemaChild(childSchema, n.Keys[j]) != nil {
				return true, []compoundMultiLeafItem{{start: 1, end: len(n.Keys), vals: n.Keys[1:j]}}
			}
		}
	}
	// Destination NAT pool `address <ip> port <n>` (packedValueSibling).
	if parentSchema != nil && parentSchema.packedValueSibling != "" && childSchema.groupReplace {
		for j := 2; j < len(n.Keys); j++ {
			if !n.KeyBracketed(j) && !n.KeyQuoted(j) && n.Keys[j] == parentSchema.packedValueSibling {
				return true, []compoundMultiLeafItem{{start: 1, end: len(n.Keys), vals: n.Keys[1:j]}}
			}
		}
	}
	// `archive-sites <url> password <secret>`.
	if n.Keys[0] == "archive-sites" {
		for j := 2; j < len(n.Keys); j++ {
			if !n.KeyBracketed(j) && !n.KeyQuoted(j) && n.Keys[j] == "password" {
				return true, []compoundMultiLeafItem{{start: 1, end: len(n.Keys), vals: n.Keys[1:j]}}
			}
		}
	}
	// Routing policy `then community add|delete|set <val>`.
	if childSchema.groupReplace && n.Keys[0] == "community" && !n.KeyBracketed(1) && !n.KeyQuoted(1) {
		switch n.Keys[1] {
		case "add", "delete", "set":
			return true, []compoundMultiLeafItem{{start: 1, end: len(n.Keys), vals: n.Keys[2:]}}
		}
	}
	// Inline trailing modifier (`source-prefix-list PL1 except`,
	// `source-prefix-list [ PL1 PL2 except ]`, `system-services [ all telnet except ]`).
	trailingMod := childSchema.blockChildTrailingModifier
	if trailingMod == "" && (n.Keys[0] == "system-services" || n.Keys[0] == "protocols") {
		trailingMod = "except"
	}
	if trailingMod != "" {
		if items, ok := partitionTrailingModifierItems20118(n, trailingMod); ok {
			return true, items
		}
	}
	// SNMP `clients` `restrict` modifier (`clients 10.0.0.0/8 restrict 192.168.0.0/16;`).
	if childSchema.snmpClientRestrictionList {
		if items, ok := partitionTrailingModifierItems20118(n, "restrict"); ok {
			return true, items
		}
	}
	// Inline `to` range (`destination-port 22 20000 to 20003`, `[ 22 20000 to 20003 443 ]`,
	// `inet6 source-port-except`, `proxy-arp`/`proxy-ndp` `address A to B`, NAT pool `address`).
	if childSchema.groupReplace || n.Keys[0] == "address" || strings.Contains(n.Keys[0], "port") {
		if items, ok := partitionToRangeItems20118(n); ok {
			return true, items
		}
	}
	return false, nil
}

func partitionTrailingModifierItems20118(n *Node, mod string) ([]compoundMultiLeafItem, bool) {
	hasMod := false
	for j := 2; j < len(n.Keys); j++ {
		if !n.KeyQuoted(j) && n.Keys[j] == mod {
			hasMod = true
			break
		}
	}
	if !hasMod {
		return nil, false
	}
	items := make([]compoundMultiLeafItem, 0, len(n.Keys)-1)
	for j := 1; j < len(n.Keys); {
		if !n.KeyQuoted(j) && n.Keys[j] == mod {
			items = append(items, compoundMultiLeafItem{start: j, end: j + 1})
			j++
			continue
		}
		if j+1 < len(n.Keys) && !n.KeyQuoted(j+1) && n.Keys[j+1] == mod {
			items = append(items, compoundMultiLeafItem{start: j, end: j + 2, vals: []string{n.Keys[j]}})
			j += 2
			continue
		}
		items = append(items, compoundMultiLeafItem{start: j, end: j + 1, vals: []string{n.Keys[j]}})
		j++
	}
	return items, true
}

func partitionToRangeItems20118(n *Node) ([]compoundMultiLeafItem, bool) {
	hasTo := false
	for j := 2; j < len(n.Keys)-1; j++ {
		if !n.KeyQuoted(j) && n.Keys[j] == "to" {
			hasTo = true
			break
		}
	}
	if !hasTo {
		return nil, false
	}
	items := make([]compoundMultiLeafItem, 0, len(n.Keys)-1)
	for j := 1; j < len(n.Keys); {
		if !n.KeyQuoted(j) && n.Keys[j] == "to" {
			items = append(items, compoundMultiLeafItem{start: j, end: j + 1})
			j++
			continue
		}
		if j+2 < len(n.Keys) && !n.KeyQuoted(j+1) && n.Keys[j+1] == "to" {
			items = append(items, compoundMultiLeafItem{
				start: j,
				end:   j + 3,
				vals:  []string{n.Keys[j], n.Keys[j+2]},
			})
			j += 3
			continue
		}
		items = append(items, compoundMultiLeafItem{start: j, end: j + 1, vals: []string{n.Keys[j]}})
		j++
	}
	return items, true
}

// removeCompoundMultiLeafItems20118 deletes only matching item spans from a
// compound multi-value leaf while preserving untouched independent members and
// keeping modifier-bound spans intact (#20118). Returns (survivingNode, removed).
func removeCompoundMultiLeafItems20118(n *Node, items []compoundMultiLeafItem, drop map[string]bool) (*Node, bool) {
	removed := false
	newKeys := append([]string(nil), n.Keys[:1]...)
	newQuoted := []bool{n.KeyQuoted(0)}
	newBracketed := []bool{n.KeyBracketed(0)}
	for _, it := range items {
		if it.matches(drop) {
			removed = true
			continue
		}
		for j := it.start; j < it.end; j++ {
			newKeys = append(newKeys, n.Keys[j])
			newQuoted = append(newQuoted, n.KeyQuoted(j))
			newBracketed = append(newBracketed, n.KeyBracketed(j))
		}
	}
	if !removed {
		return n, false
	}
	if len(newKeys) == 1 {
		return nil, true
	}
	n.replaceKeys(newKeys, newQuoted, newBracketed, n.BracketedClosed)
	return n, true
}

// splitCompoundMultiLeafByInactive20118 splits a compound multi-value leaf
// into maximal contiguous item runs by resulting Inactive state, preserving
// original member order, modifier attachment, and quote/bracket provenance
// (#20118). When no item matches, returns (nil, false). When every item
// matches or the node already has the requested state, toggles in place without
// splitting.
func splitCompoundMultiLeafByInactive20118(n *Node, items []compoundMultiLeafItem, target map[string]bool, inactive, forceLeaf bool) ([]*Node, bool) {
	matchCount := 0
	for _, it := range items {
		if it.matches(target) {
			matchCount++
		}
	}
	if matchCount == 0 {
		return nil, false
	}
	if matchCount == len(items) || n.Inactive == inactive {
		if forceLeaf {
			flatNode := &Node{
				IsLeaf:              true,
				Inactive:            inactive,
				Annotation:          n.Annotation,
				InheritedFrom:       n.InheritedFrom,
				fromGroups:          append([]string(nil), n.fromGroups...),
				packedTailSite18771: n.packedTailSite18771,
				Line:                n.Line,
				Column:              n.Column,
			}
			flatNode.replaceKeys(n.Keys, keyMask(n.KeysQuoted, len(n.Keys)), keyMask(n.KeysBracketed, len(n.Keys)), n.BracketedClosed)
			return []*Node{flatNode}, true
		}
		n.Inactive = inactive
		return []*Node{n}, true
	}

	hasQuoted := n.KeysHaveQuoteProvenance()
	hasBracketed := len(n.KeysBracketed) == len(n.Keys)
	var runs []*Node
	for i := 0; i < len(items); {
		wantInactive := n.Inactive
		if items[i].matches(target) {
			wantInactive = inactive
		}
		endIdx := i + 1
		for endIdx < len(items) {
			nextInactive := n.Inactive
			if items[endIdx].matches(target) {
				nextInactive = inactive
			}
			if nextInactive != wantInactive {
				break
			}
			endIdx++
		}
		tokStart := items[i].start
		tokEnd := items[endIdx-1].end
		runLen := 1 + (tokEnd - tokStart)
		runKeys := make([]string, 0, runLen)
		runKeys = append(runKeys, n.Keys[0])
		runKeys = append(runKeys, n.Keys[tokStart:tokEnd]...)

		var runQuoted []bool
		if hasQuoted {
			runQuoted = make([]bool, 0, runLen)
			runQuoted = append(runQuoted, n.KeyQuoted(0))
			for j := tokStart; j < tokEnd; j++ {
				runQuoted = append(runQuoted, n.KeyQuoted(j))
			}
		}
		var runBracketed []bool
		if hasBracketed {
			runBracketed = make([]bool, 0, runLen)
			runBracketed = append(runBracketed, n.KeyBracketed(0))
			for j := tokStart; j < tokEnd; j++ {
				runBracketed = append(runBracketed, n.KeyBracketed(j))
			}
		}

		isLeaf := n.IsLeaf
		if forceLeaf {
			isLeaf = true
		}
		node := &Node{
			IsLeaf:              isLeaf,
			Inactive:            wantInactive,
			InheritedFrom:       n.InheritedFrom,
			fromGroups:          append([]string(nil), n.fromGroups...),
			packedTailSite18771: n.packedTailSite18771,
			Line:                n.Line,
			Column:              n.Column,
		}
		if len(runs) == 0 {
			node.Annotation = n.Annotation
		}
		node.replaceKeys(runKeys, runQuoted, runBracketed, n.BracketedClosed)
		runs = append(runs, node)
		i = endIdx
	}
	return runs, true
}
