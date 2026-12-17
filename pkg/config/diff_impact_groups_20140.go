package config

import (
	"slices"
	"sort"
	"sync/atomic"
)

// groupImpactChildVisits instruments per-child inspections during all-groups
// impact preparation so tests can verify O(G) linear scaling (#20903).
var groupImpactChildVisits atomic.Int64

// planGroupsScopedImpactForNode computes the effective commit impact of a
// scoped edit under `groups`, `groups <name>`, or `groups <name> <subpath>`
// (#20140). Because group expansion removes the `groups` stanza from the
// effective tree, selecting `groups ...` after expansion previously always
// produced two empty trees and reported "No configuration changes (impact:
// none)". Instead, isolate only the authored delta under path, expand both
// sides with the surrounding configuration held constant so unrelated edits
// outside path never leak, and classify the resulting effective delta.
func planGroupsScopedImpactForNode(oldTree, newTree *ConfigTree, path []string, nodeID int) *ImpactPlan {
	oldPre := preparePreExpansionTreeForImpact(oldTree)
	newPre := preparePreExpansionTreeForImpact(newTree)

	oldSelected := selectScopedTreeForImpact(oldPre, path)
	newSelected := selectScopedTreeForImpact(newPre, path)
	if canonicalNodesText(oldSelected.Children) == canonicalNodesText(newSelected.Children) {
		_, oldDiag := expandEffectiveNormalizedTreeForImpact(oldPre.Clone(), nodeID)
		_, newDiag := expandEffectiveNormalizedTreeForImpact(newPre.Clone(), nodeID)
		plan := finalizeImpactPlan(nil)
		plan.Warnings = appendExpansionWarningsForImpact(oldTree == newTree, oldDiag, newDiag)
		return plan
	}

	if len(path) == 1 {
		return planAllGroupsScopedImpactForNode(oldPre, newPre, oldTree == newTree, nodeID)
	}

	groupName := path[1]
	newHasGroup := len(collectGroupDefNodesForImpact(newPre, groupName)) > 0
	var baseTree, candTree *ConfigTree
	if newHasGroup {
		candTree = newPre.Clone()
		baseTree = newPre.Clone()
		if len(path) == 2 {
			replaceGroupDefForImpact(baseTree, groupName, collectGroupDefNodesForImpact(oldPre, groupName))
		} else {
			replaceGroupSubpathForImpact(baseTree, oldPre, groupName, path[2:])
		}
	} else {
		baseTree = oldPre.Clone()
		candTree = oldPre.Clone()
		if len(path) == 2 {
			replaceGroupDefForImpact(candTree, groupName, nil)
		} else {
			replaceGroupSubpathForImpact(candTree, newPre, groupName, path[2:])
		}
	}

	baseEff, baseDiag := expandEffectiveNormalizedTreeForImpact(baseTree, nodeID)
	candEff, candDiag := expandEffectiveNormalizedTreeForImpact(candTree, nodeID)
	plan := planConfigImpactEffective(baseEff, candEff)
	plan.Warnings = appendExpansionWarningsForImpact(oldTree == newTree, baseDiag, candDiag)
	return plan
}

func planAllGroupsScopedImpactForNode(oldPre, newPre *ConfigTree, sameTree bool, nodeID int) *ImpactPlan {
	oldGroups := collectGroupNamesForImpact(oldPre)
	newGroups := collectGroupNamesForImpact(newPre)

	var allChanges []ImpactChange
	var warnings []string
	warnSeen := make(map[string]struct{})
	addWarnings := func(ws []string) {
		for _, w := range ws {
			if _, dup := warnSeen[w]; !dup {
				warnSeen[w] = struct{}{}
				warnings = append(warnings, w)
			}
		}
	}

	// Evaluate all groups present in newPre together against their oldPre bodies
	// (using empty placeholder groups for newly added groups so apply-groups
	// references in base resolve cleanly). Index oldPre once and rebuild baseTree
	// in a single pass rather than scanning per group (#20903).
	if len(newGroups) > 0 {
		oldDefsByName := indexGroupDefsForImpact(oldPre)
		candTree := newPre.Clone()
		baseTree := newPre.Clone()
		replaceAllGroupDefsForImpact(baseTree, newGroups, oldDefsByName)
		baseEff, baseDiag := expandEffectiveNormalizedTreeForImpact(baseTree, nodeID)
		candEff, candDiag := expandEffectiveNormalizedTreeForImpact(candTree, nodeID)
		subPlan := planConfigImpactEffective(baseEff, candEff)
		allChanges = append(allChanges, subPlan.Changes...)
		addWarnings(appendExpansionWarningsForImpact(sameTree, baseDiag, candDiag))
	}

	// Evaluate groups deleted from newPre against oldPre so removing an applied
	// group reports its effective deletion impact.
	newSet := make(map[string]bool, len(newGroups))
	for _, g := range newGroups {
		newSet[g] = true
	}
	var deletedGroups []string
	for _, g := range oldGroups {
		if !newSet[g] {
			deletedGroups = append(deletedGroups, g)
		}
	}
	if len(deletedGroups) > 0 {
		baseTree := oldPre.Clone()
		candTree := oldPre.Clone()
		replaceAllGroupDefsForImpact(candTree, deletedGroups, nil)
		baseEff, baseDiag := expandEffectiveNormalizedTreeForImpact(baseTree, nodeID)
		candEff, candDiag := expandEffectiveNormalizedTreeForImpact(candTree, nodeID)
		subPlan := planConfigImpactEffective(baseEff, candEff)
		allChanges = append(allChanges, subPlan.Changes...)
		addWarnings(appendExpansionWarningsForImpact(sameTree, baseDiag, candDiag))
	}

	sort.SliceStable(allChanges, func(i, j int) bool {
		ri, rj := ImpactTierRank(allChanges[i].Impact), ImpactTierRank(allChanges[j].Impact)
		if ri != rj {
			return ri > rj
		}
		if allChanges[i].Path != allChanges[j].Path {
			return allChanges[i].Path < allChanges[j].Path
		}
		return allChanges[i].Kind < allChanges[j].Kind
	})
	plan := finalizeImpactPlan(allChanges)
	plan.Warnings = warnings
	return plan
}

func preparePreExpansionTreeForImpact(t *ConfigTree) *ConfigTree {
	if t == nil {
		return &ConfigTree{}
	}
	eff := t.cloneForExpansion()
	normalizeCompactStanzas(eff)
	stripAnnotationsForImpact(eff.Children)
	return eff
}

func collectGroupNamesForImpact(t *ConfigTree) []string {
	if t == nil {
		return nil
	}
	seen := make(map[string]struct{})
	for _, root := range t.FindChildren("groups") {
		for _, ch := range root.Children {
			if ch == nil || len(ch.Keys) == 0 {
				continue
			}
			seen[ch.Keys[0]] = struct{}{}
		}
	}
	names := make([]string, 0, len(seen))
	for name := range seen {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func indexGroupDefsForImpact(t *ConfigTree) map[string][]*Node {
	defs := make(map[string][]*Node)
	if t == nil {
		return defs
	}
	for _, root := range t.FindChildren("groups") {
		for _, ch := range root.Children {
			groupImpactChildVisits.Add(1)
			if ch == nil || len(ch.Keys) == 0 {
				continue
			}
			name := ch.Keys[0]
			defs[name] = append(defs[name], ch)
		}
	}
	return defs
}

// replaceAllGroupDefsForImpact replaces all definitions for groupNames across
// all top-level `groups` containers in dst in a single O(G) pass (#20903),
// preserving repeated definitions, author order, and empty-placeholder removal.
func replaceAllGroupDefsForImpact(dst *ConfigTree, groupNames []string, defsByName map[string][]*Node) {
	if dst == nil || len(groupNames) == 0 {
		return
	}
	replaceSet := make(map[string]struct{}, len(groupNames))
	for _, g := range groupNames {
		replaceSet[g] = struct{}{}
	}
	roots := dst.FindChildren("groups")
	for _, root := range roots {
		kept := root.Children[:0]
		for _, ch := range root.Children {
			groupImpactChildVisits.Add(1)
			if ch != nil && len(ch.Keys) > 0 {
				if _, drop := replaceSet[ch.Keys[0]]; drop {
					continue
				}
			}
			kept = append(kept, ch)
		}
		root.Children = kept
	}
	var targetRoot *Node
	if len(roots) > 0 {
		targetRoot = roots[0]
	} else {
		targetRoot = &Node{Keys: []string{"groups"}}
		dst.Children = append(dst.Children, targetRoot)
	}
	for _, g := range groupNames {
		srcNodes := defsByName[g]
		if len(srcNodes) == 0 {
			targetRoot.Children = append(targetRoot.Children, &Node{Keys: []string{g}})
			continue
		}
		targetRoot.Children = append(targetRoot.Children, cloneNodes(srcNodes)...)
	}
}

func collectGroupDefNodesForImpact(t *ConfigTree, groupName string) []*Node {
	if t == nil {
		return nil
	}
	var out []*Node
	for _, root := range t.FindChildren("groups") {
		for _, ch := range root.Children {
			if ch != nil && len(ch.Keys) > 0 && ch.Keys[0] == groupName {
				out = append(out, ch)
			}
		}
	}
	return out
}

// replaceGroupDefForImpact replaces every definition of groupName under all
// top-level `groups` containers in dst with clones of srcNodes. When srcNodes
// is empty, an empty container `<groupName> {}` is installed so existing
// `apply-groups <groupName>` references expand cleanly to inheriting nothing.
func replaceGroupDefForImpact(dst *ConfigTree, groupName string, srcNodes []*Node) {
	roots := dst.FindChildren("groups")
	for _, root := range roots {
		kept := root.Children[:0]
		for _, ch := range root.Children {
			if ch != nil && len(ch.Keys) > 0 && ch.Keys[0] == groupName {
				continue
			}
			kept = append(kept, ch)
		}
		root.Children = kept
	}
	var targetRoot *Node
	if len(roots) > 0 {
		targetRoot = roots[0]
	} else {
		targetRoot = &Node{Keys: []string{"groups"}}
		dst.Children = append(dst.Children, targetRoot)
	}
	if len(srcNodes) == 0 {
		targetRoot.Children = append(targetRoot.Children, &Node{Keys: []string{groupName}})
		return
	}
	targetRoot.Children = append(targetRoot.Children, cloneNodes(srcNodes)...)
}

// replaceGroupSubpathForImpact replaces subpath inside dst's groupName body
// with the corresponding subpath from src's groupName body.
func replaceGroupSubpathForImpact(dst, src *ConfigTree, groupName string, subpath []string) {
	dstGroups := collectGroupDefNodesForImpact(dst, groupName)
	for _, g := range dstGroups {
		subTree := &ConfigTree{Children: g.Children}
		subTree.DeletePath(subpath)
		g.Children = subTree.Children
	}
	if len(dstGroups) == 0 {
		replaceGroupDefForImpact(dst, groupName, nil)
		dstGroups = collectGroupDefNodesForImpact(dst, groupName)
	}

	srcGroups := collectGroupDefNodesForImpact(src, groupName)
	if len(srcGroups) == 0 {
		return
	}
	srcBody := &ConfigTree{}
	for _, g := range srcGroups {
		srcBody.Children = append(srcBody.Children, cloneNodes(g.Children)...)
	}
	selected := selectScopedTreeForImpact(srcBody, subpath)
	if len(selected.Children) == 0 {
		return
	}
	mergeNodesIntoChildrenForImpact(&dstGroups[0].Children, cloneNodes(selected.Children))
}

func mergeNodesIntoChildrenForImpact(dst *[]*Node, incoming []*Node) {
	for _, inc := range incoming {
		if inc == nil {
			continue
		}
		if !inc.IsLeaf {
			var existing *Node
			for _, cur := range *dst {
				if cur != nil && !cur.IsLeaf && slices.Equal(cur.Keys, inc.Keys) {
					existing = cur
					break
				}
			}
			if existing != nil {
				mergeNodesIntoChildrenForImpact(&existing.Children, inc.Children)
				continue
			}
		}
		*dst = append(*dst, inc)
	}
}
