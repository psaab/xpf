package config

import (
	"fmt"
	"slices"
	"strings"
)

// preserveEmptyAncestorsForScopedImpact ensures that when a scoped leaf
// addition or removal produces an empty tree on one side of a diff, any
// existing parent container chain present in fullTree (such as
// `interfaces ge-0/0/0` or `interfaces ge-0/0/0 unit 0`) is materialized as an
// empty shell on that side without leaking sibling leaves (#20685). Without
// this shell, diffInterfacesImpact sees a missing interface on one side and
// misclassifies a description-only edit as a physical port add/delete restart.
func preserveEmptyAncestorsForScopedImpact(fullTree, scopedTree, peerScoped *ConfigTree) {
	if fullTree == nil || scopedTree == nil || peerScoped == nil {
		return
	}
	if len(scopedTree.Children) > 0 || len(peerScoped.Children) == 0 {
		return
	}
	var chains [][][]string
	var collect func(nodes []*Node, prefix [][]string)
	collect = func(nodes []*Node, prefix [][]string) {
		for _, n := range nodes {
			if n == nil || len(n.Keys) == 0 {
				continue
			}
			if n.IsLeaf || len(n.Children) == 0 {
				if len(prefix) >= 2 {
					cp := make([][]string, len(prefix))
					copy(cp, prefix)
					chains = append(chains, cp)
				}
				continue
			}
			next := append(append([][]string(nil), prefix...), n.Keys)
			collect(n.Children, next)
		}
	}
	collect(peerScoped.Children, nil)

	for _, chain := range chains {
		matchedDepth := matchedAncestorDepthInTree(fullTree.Children, chain)
		if matchedDepth < 2 {
			continue
		}
		materializeEmptyAncestorChain(&scopedTree.Children, chain[:matchedDepth])
	}
}

func matchedAncestorDepthInTree(nodes []*Node, chain [][]string) int {
	if len(chain) == 0 {
		return 0
	}
	want := chain[0]
	best := 0
	for _, n := range nodes {
		if n == nil || len(n.Keys) == 0 {
			continue
		}
		if slices.Equal(n.Keys, want) {
			d := 1 + matchedAncestorDepthInTree(n.Children, chain[1:])
			if d > best {
				best = d
			}
		} else if len(want) < len(n.Keys) && slices.Equal(n.Keys[:len(want)], want) {
			// Packed container node (e.g. `unit 0 family inet ...`): the ancestor
			// itself exists even if deeper children are packed into Keys.
			if 1 > best {
				best = 1
			}
		}
	}
	return best
}

func materializeEmptyAncestorChain(dst *[]*Node, chain [][]string) {
	cur := dst
	for _, keys := range chain {
		var parent *Node
		for _, existing := range *cur {
			if existing != nil && !existing.IsLeaf && slices.Equal(existing.Keys, keys) {
				parent = existing
				break
			}
		}
		if parent == nil {
			parent = &Node{Keys: append([]string(nil), keys...)}
			*cur = append(*cur, parent)
		}
		cur = &parent.Children
	}
}

// isAuthoredExpansionScopePath reports whether path targets authored
// configuration that group or interface-range expansion strips from the
// effective tree (`apply-groups`, `apply-groups-except`, or
// `interfaces interface-range ...`) (#20690).
func isAuthoredExpansionScopePath(path []string) bool {
	if len(path) == 0 {
		return false
	}
	if len(path) >= 2 && path[0] == "interfaces" && path[1] == "interface-range" {
		return true
	}
	for _, seg := range path {
		if seg == "apply-groups" || seg == "apply-groups-except" {
			return true
		}
	}
	return false
}

// planAuthoredExpansionScopedImpactForNode isolates authored edits to
// expansion-consumed selectors (`apply-groups`, `apply-groups-except`,
// `interfaces interface-range ...`) before expansion so their effective impact
// is reported accurately without leaking unrelated simultaneous edits (#20690).
func planAuthoredExpansionScopedImpactForNode(oldTree, newTree *ConfigTree, path []string, nodeID int) *ImpactPlan {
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

	candTree := newPre.Clone()
	baseTree := newPre.Clone()
	deleteAllAtPathForImpact(baseTree, path)
	if len(oldSelected.Children) > 0 {
		mergeNodesIntoChildrenForImpact(&baseTree.Children, cloneNodes(oldSelected.Children))
		// If oldSelected references a group whose definition was removed in
		// newPre, copy that group definition from oldPre into baseTree so
		// baseTree expands cleanly without spurious missing-group warnings.
		ensureReferencedGroupDefsForImpact(baseTree, oldPre, oldSelected.Children)
	}

	baseEff, baseDiag := expandEffectiveNormalizedTreeForImpact(baseTree, nodeID)
	candEff, candDiag := expandEffectiveNormalizedTreeForImpact(candTree, nodeID)
	plan := planConfigImpactEffective(baseEff, candEff)
	plan.Warnings = appendExpansionWarningsForImpact(oldTree == newTree, baseDiag, candDiag)
	return plan
}

func deleteAllAtPathForImpact(tree *ConfigTree, path []string) {
	if tree == nil || len(path) == 0 {
		return
	}
	limit := tree.NodeCount()
	for i := 0; i < limit; i++ {
		if err := tree.DeletePath(path); err != nil {
			break
		}
	}
}

func ensureReferencedGroupDefsForImpact(dst, oldPre *ConfigTree, nodes []*Node) {
	var refs []string
	var walk func([]*Node)
	walk = func(ns []*Node) {
		for _, n := range ns {
			if n == nil || len(n.Keys) == 0 {
				continue
			}
			if n.Keys[0] == "apply-groups" && len(n.Keys) > 1 {
				refs = append(refs, n.Keys[1:]...)
			}
			walk(n.Children)
		}
	}
	walk(nodes)
	if len(refs) == 0 {
		return
	}
	existing := make(map[string]bool)
	for _, g := range collectGroupNamesForImpact(dst) {
		existing[g] = true
	}
	oldDefs := indexGroupDefsForImpact(oldPre)
	var targetRoot *Node
	if roots := dst.FindChildren("groups"); len(roots) > 0 {
		targetRoot = roots[0]
	}
	for _, name := range refs {
		if existing[name] {
			continue
		}
		defs := oldDefs[name]
		if len(defs) == 0 {
			continue
		}
		if targetRoot == nil {
			targetRoot = &Node{Keys: []string{"groups"}}
			dst.Children = append(dst.Children, targetRoot)
		}
		targetRoot.Children = append(targetRoot.Children, cloneNodes(defs)...)
		existing[name] = true
	}
}

// collectUnitVlanTagAttrs normalizes `vlan-id`, `inner-vlan-id`, and
// `vlan-tags` (both braced and packed) into canonical unit VLAN stack values
// so equivalent outer/inner VID changes produce identical port-restart
// classification regardless of spelling (#20696).
func collectUnitVlanTagAttrs(units []*Node, parts map[string][]string) {
	var (
		hasExplicitVlanID      bool
		hasExplicitInnerVlanID bool
		explicitVlanID         string
		explicitInnerVlanID    string
		tagsOuterRaw           string
		tagsHasOuter           bool
		tagsInnerRaw           string
		tagsHasInner           bool
		fallbackRaw            []string
	)
	recordVlanTags := func(n *Node) {
		outerRaw, hasOuter, innerRaw, hasInner, ok := vlanTagsNodeParts(n)
		if !ok {
			fallbackRaw = append(fallbackRaw, strings.TrimSpace(canonicalNodesText([]*Node{n})))
			return
		}
		if hasOuter {
			tagsOuterRaw = outerRaw
			tagsHasOuter = true
		}
		if hasInner {
			tagsInnerRaw = innerRaw
			tagsHasInner = true
		}
	}
	for _, u := range units {
		if u == nil {
			continue
		}
		for _, ch := range u.Children {
			if ch == nil || len(ch.Keys) == 0 {
				continue
			}
			switch ch.Keys[0] {
			case "vlan-id":
				hasExplicitVlanID = true
				explicitVlanID = strings.TrimSpace(nodeVal(ch))
			case "inner-vlan-id":
				hasExplicitInnerVlanID = true
				explicitInnerVlanID = strings.TrimSpace(nodeVal(ch))
			case "vlan-tags":
				recordVlanTags(ch)
			}
		}
		if len(u.Keys) >= 3 {
			tail := u.Keys[2:]
			for i := 0; i < len(tail); i++ {
				switch tail[i] {
				case "vlan-id":
					if i+1 < len(tail) && !portRestartUnitAttrs[tail[i+1]] && tail[i+1] != "vlan-tags" {
						hasExplicitVlanID = true
						explicitVlanID = tail[i+1]
						i++
					}
				case "inner-vlan-id":
					if i+1 < len(tail) && !portRestartUnitAttrs[tail[i+1]] && tail[i+1] != "vlan-tags" {
						hasExplicitInnerVlanID = true
						explicitInnerVlanID = tail[i+1]
						i++
					}
				case "vlan-tags":
					j := i + 1
					for j < len(tail) && (tail[j] == "outer" || tail[j] == "inner") && j+1 < len(tail) {
						j += 2
					}
					if j > i+1 {
						recordVlanTags(&Node{Keys: tail[i:j]})
						i = j - 1
					} else {
						fallbackRaw = append(fallbackRaw, "vlan-tags;")
					}
				}
			}
		}
	}

	outerVal := ""
	innerVal := ""
	outerTPID := uint16(0)

	if hasExplicitVlanID && explicitVlanID != "" {
		if _, vid, err := parseTPIDVlanToken(explicitVlanID, false); err == nil {
			outerVal = fmt.Sprintf("%d", vid)
		} else {
			outerVal = explicitVlanID
		}
	}
	if hasExplicitInnerVlanID && explicitInnerVlanID != "" {
		if _, vid, err := parseTPIDVlanToken(explicitInnerVlanID, true); err == nil {
			innerVal = fmt.Sprintf("%d", vid)
		} else {
			innerVal = explicitInnerVlanID
		}
	}
	if tagsHasOuter {
		tpid, vid, err := parseTPIDVlanToken(tagsOuterRaw, false)
		if err == nil {
			if !hasExplicitVlanID {
				outerVal = fmt.Sprintf("%d", vid)
				outerTPID = tpid
			} else if tpid != 0 && outerTPID == 0 {
				outerTPID = tpid
			}
		} else {
			fallbackRaw = append(fallbackRaw, "outer "+tagsOuterRaw)
		}
	}
	if tagsHasInner {
		_, vid, err := parseTPIDVlanToken(tagsInnerRaw, true)
		if err == nil {
			if !hasExplicitInnerVlanID {
				innerVal = fmt.Sprintf("%d", vid)
			}
		} else {
			fallbackRaw = append(fallbackRaw, "inner "+tagsInnerRaw)
		}
	}
	if innerVal != "" && outerTPID == 0 {
		outerTPID = EtherType8021ad
	}
	if outerVal != "" {
		if outerTPID != 0 {
			parts["vlan-id"] = append(parts["vlan-id"], fmt.Sprintf("vlan-id 0x%04x.%s;", outerTPID, outerVal))
		} else {
			parts["vlan-id"] = append(parts["vlan-id"], fmt.Sprintf("vlan-id %s;", outerVal))
		}
	}
	if innerVal != "" {
		parts["inner-vlan-id"] = append(parts["inner-vlan-id"], fmt.Sprintf("inner-vlan-id %s;", innerVal))
	}
	if len(fallbackRaw) > 0 {
		parts["vlan-tags"] = append(parts["vlan-tags"], fallbackRaw...)
	}
}

// EffectiveSNMPEnabled reports whether cfg asks for a running SNMP agent,
// matching pkg/daemon/daemon_snmp_reconcile.go's snmpEnabled predicate (#20701).
func EffectiveSNMPEnabled(cfg *Config) bool {
	if cfg == nil || cfg.System.SNMP == nil {
		return false
	}
	s := cfg.System.SNMP
	if len(s.Communities) == 0 && len(s.V3Users) == 0 && len(s.TrapGroups) == 0 {
		return false
	}
	for _, p := range cfg.System.DisabledProcesses {
		if p == "snmpd" {
			return false
		}
	}
	return true
}

// treeSNMPEffectiveState inspects a normalized effective ConfigTree to
// determine whether an SNMP agent is configured (community, v3 user, or
// trap-group) and whether `system processes snmpd disable` is set (#20701).
func treeSNMPEffectiveState(tree *ConfigTree) (configured bool, snmpdDisabled bool) {
	if tree == nil {
		return false, false
	}
	var sys SystemConfig
	var cfg Config
	for _, root := range tree.Children {
		if root == nil {
			continue
		}
		switch root.Name() {
		case "snmp":
			_ = compileSNMP(root, &sys, &cfg, true)
		case "system":
			for _, ch := range root.Children {
				if ch == nil {
					continue
				}
				switch ch.Name() {
				case "snmp":
					_ = compileSNMP(ch, &sys, &cfg, true)
				case "processes":
					if isProcessDisabledInProcessesNode(ch, "snmpd") {
						snmpdDisabled = true
					}
				}
			}
		}
	}
	if sys.SNMP != nil && (len(sys.SNMP.Communities) > 0 || len(sys.SNMP.V3Users) > 0 || len(sys.SNMP.TrapGroups) > 0) {
		configured = true
	}
	return configured, snmpdDisabled
}

func isProcessDisabledInProcessesNode(child *Node, procName string) bool {
	if child == nil {
		return false
	}
	if len(child.Keys) >= 2 {
		if len(child.Keys) == 2 && child.Keys[1] == procName && child.FindChild("disable") != nil {
			return true
		}
		for i := 1; i+1 < len(child.Keys); i++ {
			if child.Keys[i+1] == "disable" {
				if child.Keys[i] == procName {
					return true
				}
				i++
			}
		}
	}
	for _, proc := range child.Children {
		if proc != nil && proc.Name() == procName && (proc.FindChild("disable") != nil || nodeVal(proc) == "disable") {
			return true
		}
	}
	return false
}
