package config

import (
	"fmt"
	"slices"
	"sort"
	"strings"
)

// ImpactTier classifies the operational blast radius of a configuration change.
type ImpactTier string

const (
	// ImpactNone means no effective configuration difference exists.
	ImpactNone ImpactTier = "none"
	// ImpactHotSnapshot means the change applies via live in-place RCU /
	// dataplane snapshot update with zero port flaps or daemon restarts.
	ImpactHotSnapshot ImpactTier = "hot-snapshot"
	// ImpactPortRestart means one or more dataplane ports / queues / workers
	// must be reconfigured or restarted.
	ImpactPortRestart ImpactTier = "port-restart"
	// ImpactServiceRestart means one or more control-plane daemons / listeners
	// (FRR, strongSwan/IPsec, web-management, SNMP, DHCP, sshd, HA cluster)
	// must reload or restart.
	ImpactServiceRestart ImpactTier = "service-restart"
)

// ImpactTierRank returns an ordering rank for ImpactTier severity comparison.
func ImpactTierRank(t ImpactTier) int {
	switch t {
	case ImpactNone:
		return 0
	case ImpactHotSnapshot:
		return 1
	case ImpactServiceRestart:
		return 2
	case ImpactPortRestart:
		return 3
	default:
		return 0
	}
}

// ImpactChange is one classified configuration delta in a commit impact plan.
type ImpactChange struct {
	Kind        string     `json:"kind"`
	Verb        string     `json:"verb"` // "add", "modify", "delete", "replace"
	Path        string     `json:"path"`
	Impact      ImpactTier `json:"impact"`
	PortRestart bool       `json:"port_restart,omitempty"`
	Ports       []string   `json:"ports,omitempty"`
	Services    []string   `json:"services,omitempty"`
	// RestartWhy names the exact configuration attribute or subsystem reason
	// that prevents a hot-snapshot apply. Always non-empty when Impact is
	// ImpactPortRestart or ImpactServiceRestart, and always empty otherwise.
	RestartWhy string `json:"restart_why,omitempty"`
	// RestartCost describes the operational blast radius of the restart
	// (affected ports, sessions, or control-plane daemons).
	RestartCost string `json:"restart_cost,omitempty"`
	Old         string `json:"old,omitempty"`
	New         string `json:"new,omitempty"`
}

// ImpactPlan is the structured restart-impact plan for diffing two configs.
type ImpactPlan struct {
	MaxImpact   ImpactTier     `json:"max_impact"`
	PortRestart bool           `json:"port_restart,omitempty"`
	Ports       []string       `json:"ports,omitempty"`
	Services    []string       `json:"services,omitempty"`
	RestartCost string         `json:"restart_cost,omitempty"`
	Warnings    []string       `json:"warnings,omitempty"`
	Changes     []ImpactChange `json:"changes"`
	Summary     string         `json:"summary"`
}

// portRestartIfaceAttrs lists interface-level attributes that require
// reconfiguring/restarting the dataplane port rather than a live snapshot swap.
var portRestartIfaceAttrs = map[string]bool{
	"vlan-tagging":             true,
	"flexible-vlan-tagging":    true,
	"native-vlan-id":           true,
	"mtu":                      true,
	"mac":                      true,
	"speed":                    true,
	"duplex":                   true,
	"link-mode":                true,
	"disable":                  true,
	"encapsulation":            true,
	"gigether-options":         true,
	"redundant-ether-options":  true,
	"aggregated-ether-options": true,
	"ether-options":            true,
	"fabric-options":           true,
	"tunnel":                   true,
	"dataplane-type":           true,
	"driver":                   true,
	"queues":                   true,
	"rx-queues":                true,
	"tx-queues":                true,
	"cores":                    true,
	"zero-copy":                true,
}

// portRestartUnitAttrs lists logical-unit attributes that require port/tunnel
// reconfiguration rather than a live L3/address/filter snapshot update.
var portRestartUnitAttrs = map[string]bool{
	"vlan-id":       true,
	"inner-vlan-id": true,
	"tunnel":        true,
	"disable":       true,
	"encapsulation": true,
}

// dataplaneSystemAttrs lists `system` sub-stanzas that control the dataplane
// engine topology (worker threads, ring geometry, DPDK/AF_XDP/io_uring mode).
var dataplaneSystemAttrs = map[string]bool{
	"dataplane-type": true,
	"dataplane":      true,
	"userspace-dp":   true,
	"dpdk":           true,
}

// PlanConfigImpact computes a deterministic, classified restart-impact plan
// comparing oldTree (active) to newTree (candidate) using generic standalone
// group expansion (nodeID < 0). Inactive nodes are stripped before comparison
// so inactive-only comments do not trigger false restarts, while toggling
// `inactive:` on an active stanza is observed as an add or delete of that
// effective subtree.
func PlanConfigImpact(oldTree, newTree *ConfigTree) *ImpactPlan {
	return PlanConfigImpactForNode(oldTree, newTree, -1)
}

// PlanConfigImpactForNode computes a restart-impact plan expanding `${node}`
// group references for the specified cluster member (`nodeID >= 0`) or using
// the generic standalone fallback when `nodeID < 0` (#19606).
func PlanConfigImpactForNode(oldTree, newTree *ConfigTree, nodeID int) *ImpactPlan {
	oldEff, oldDiag := effectiveTreeForImpactForNode(oldTree, nodeID)
	newEff, newDiag := effectiveTreeForImpactForNode(newTree, nodeID)
	plan := planConfigImpactEffective(oldEff, newEff)
	plan.Warnings = appendExpansionWarningsForImpact(oldTree == newTree, oldDiag, newDiag)
	return plan
}

// PlanConfigImpactAtPath computes a restart-impact plan strictly scoped to the
// subtree at path so callers with path-restricted read authorization never
// inspect or disclose deltas outside path (#19589). An empty path is equivalent
// to PlanConfigImpact.
func PlanConfigImpactAtPath(oldTree, newTree *ConfigTree, path []string) *ImpactPlan {
	return PlanConfigImpactAtPathForNode(oldTree, newTree, path, -1)
}

// PlanConfigImpactAtPathForNode expands both trees for nodeID before narrowing
// to path so inherited changes from `${node}` groups under path are evaluated
// for the actual cluster member (#19606). When path targets the authored
// `groups` stanza (`groups`, `groups <name>`, or a subpath within a group), it
// evaluates the effective impact of that group delta rather than scoping after
// group expansion strips the `groups` stanza (#20140).
func PlanConfigImpactAtPathForNode(oldTree, newTree *ConfigTree, path []string, nodeID int) *ImpactPlan {
	if len(path) == 0 {
		return PlanConfigImpactForNode(oldTree, newTree, nodeID)
	}
	if path[0] == "groups" {
		return planGroupsScopedImpactForNode(oldTree, newTree, path, nodeID)
	}
	if isAuthoredExpansionScopePath(path) {
		return planAuthoredExpansionScopedImpactForNode(oldTree, newTree, path, nodeID)
	}
	oldEff, oldDiag := effectiveTreeForImpactForNode(oldTree, nodeID)
	newEff, newDiag := effectiveTreeForImpactForNode(newTree, nodeID)
	oldScoped := selectScopedTreeForImpact(oldEff, path)
	newScoped := selectScopedTreeForImpact(newEff, path)
	preserveEmptyAncestorsForScopedImpact(oldEff, oldScoped, newScoped)
	preserveEmptyAncestorsForScopedImpact(newEff, newScoped, oldScoped)
	plan := planConfigImpactEffectiveWithContext(oldScoped, newScoped, oldEff, newEff)
	plan.Warnings = appendExpansionWarningsForImpact(oldTree == newTree, oldDiag, newDiag)
	return plan
}

type impactEffectiveDiag struct {
	groupErr      error
	rangeErr      error
	rangeWarnings []string
}

func appendExpansionWarningsForImpact(sameTree bool, oldDiag, newDiag impactEffectiveDiag) []string {
	var warnings []string
	seen := make(map[string]struct{})
	add := func(w string) {
		if _, dup := seen[w]; dup {
			return
		}
		seen[w] = struct{}{}
		warnings = append(warnings, w)
	}
	if oldDiag.groupErr != nil {
		add(fmt.Sprintf(
			"group expansion unresolved in base config: %v; impact plan evaluated without full group inheritance", oldDiag.groupErr))
	}
	if newDiag.groupErr != nil && !(sameTree && oldDiag.groupErr != nil && newDiag.groupErr.Error() == oldDiag.groupErr.Error()) {
		add(fmt.Sprintf(
			"group expansion unresolved in candidate config: %v; impact plan evaluated without full group inheritance", newDiag.groupErr))
	}
	if oldDiag.rangeErr != nil {
		add(fmt.Sprintf(
			"interface-range expansion unresolved in base config: %v; impact plan evaluated without full interface-range expansion", oldDiag.rangeErr))
	}
	if newDiag.rangeErr != nil && !(sameTree && oldDiag.rangeErr != nil && newDiag.rangeErr.Error() == oldDiag.rangeErr.Error()) {
		add(fmt.Sprintf(
			"interface-range expansion unresolved in candidate config: %v; impact plan evaluated without full interface-range expansion", newDiag.rangeErr))
	}
	for _, w := range oldDiag.rangeWarnings {
		add(w)
	}
	for _, w := range newDiag.rangeWarnings {
		add(w)
	}
	return warnings
}

// selectScopedTreeForImpact narrows tree to path and rebuilds the ancestor
// chain using each matched node's true AST ancestor key tuples rather than
// splitting compound keys into single-token nodes (#20367). Preserving real
// node boundaries (such as compound `unit <n>` nodes) ensures scoped impact
// below `unit <n>` retains the exact same restart classification as unscoped
// planning.
func selectScopedTreeForImpact(tree *ConfigTree, path []string) *ConfigTree {
	if tree == nil || len(path) == 0 {
		return &ConfigTree{}
	}
	rendered := navigateRenderedMatches(tree.Children, path)
	if len(rendered) == 0 {
		return &ConfigTree{}
	}
	root := &ConfigTree{}
	for _, m := range rendered {
		cur := &root.Children
		for i := 0; i < len(m.ancestors)-1; i++ {
			start := 0
			if i > 0 {
				start = len(m.ancestors[i-1])
			}
			ancKeys := m.ancestors[i][start:]
			var parent *Node
			for _, existing := range *cur {
				if existing != nil && !existing.IsLeaf && slices.Equal(existing.Keys, ancKeys) {
					parent = existing
					break
				}
			}
			if parent == nil {
				parent = &Node{Keys: append([]string(nil), ancKeys...)}
				*cur = append(*cur, parent)
			}
			cur = &parent.Children
		}
		*cur = append(*cur, m.node)
	}
	return root
}

func planConfigImpactEffective(oldEff, newEff *ConfigTree) *ImpactPlan {
	return planConfigImpactEffectiveWithContext(oldEff, newEff, oldEff, newEff)
}

func planConfigImpactEffectiveWithContext(oldEff, newEff, oldFull, newFull *ConfigTree) *ImpactPlan {
	var changes []ImpactChange

	oldSections := groupChildrenByName(oldEff)
	newSections := groupChildrenByName(newEff)
	sectionNames := sortedUnionKeys(oldSections, newSections)
	topSNMPChanged := canonicalNodesText(oldSections["snmp"]) != canonicalNodesText(newSections["snmp"])

	for _, sec := range sectionNames {
		oNodes := oldSections[sec]
		nNodes := newSections[sec]
		if canonicalNodesText(oNodes) == canonicalNodesText(nNodes) {
			continue
		}
		switch sec {
		case "interfaces":
			changes = append(changes, diffInterfacesImpact(oNodes, nNodes)...)
		case "system":
			changes = append(changes, diffSystemImpact(oNodes, nNodes, oldFull, newFull, topSNMPChanged)...)
		case "security":
			changes = append(changes, diffSecurityImpact(oNodes, nNodes)...)
		case "protocols":
			changes = append(changes, diffProtocolsImpact("protocols", oNodes, nNodes)...)
		case "routing-instances":
			changes = append(changes, diffRoutingInstancesImpact(oNodes, nNodes)...)
		case "chassis":
			changes = append(changes, diffChassisImpact(oNodes, nNodes)...)
		case "forwarding-options":
			changes = append(changes, diffForwardingOptionsImpact(oNodes, nNodes)...)
		case "bridge-domains":
			changes = append(changes, diffBridgeDomainsImpact(oNodes, nNodes)...)
		case "services":
			changes = append(changes, diffTopServicesImpact(oNodes, nNodes)...)
		case "snmp":
			changes = append(changes, ImpactChange{
				Kind:        "services-snmp",
				Verb:        diffVerb(oNodes, nNodes),
				Path:        "snmp",
				Impact:      ImpactServiceRestart,
				Services:    []string{"snmpd"},
				RestartWhy:  "SNMP agent configuration changed",
				RestartCost: "SNMP daemon reloaded",
			})
		default:
			changes = append(changes, makeHotChange(sec, sec, oNodes, nNodes))
		}
	}

	sort.SliceStable(changes, func(i, j int) bool {
		ri, rj := ImpactTierRank(changes[i].Impact), ImpactTierRank(changes[j].Impact)
		if ri != rj {
			return ri > rj
		}
		if changes[i].Path != changes[j].Path {
			return changes[i].Path < changes[j].Path
		}
		return changes[i].Kind < changes[j].Kind
	})

	return finalizeImpactPlan(changes)
}

func finalizeImpactPlan(changes []ImpactChange) *ImpactPlan {
	plan := &ImpactPlan{
		MaxImpact: ImpactNone,
		Changes:   changes,
	}
	if plan.Changes == nil {
		plan.Changes = []ImpactChange{}
	}
	portSet := make(map[string]struct{})
	svcSet := make(map[string]struct{})
	var hotCount, portCount, svcCount int
	var hasGlobalDataplaneRestart bool
	scopedPortCostSeen := make(map[string]struct{})
	var scopedPortCosts []string

	for _, ch := range changes {
		if ImpactTierRank(ch.Impact) > ImpactTierRank(plan.MaxImpact) {
			plan.MaxImpact = ch.Impact
		}
		if ch.PortRestart {
			plan.PortRestart = true
			if len(ch.Ports) == 0 {
				if ch.Kind == "dataplane" {
					hasGlobalDataplaneRestart = true
				} else if ch.RestartCost != "" {
					if _, dup := scopedPortCostSeen[ch.RestartCost]; !dup {
						scopedPortCostSeen[ch.RestartCost] = struct{}{}
						scopedPortCosts = append(scopedPortCosts, ch.RestartCost)
					}
				}
			}
		}
		switch ch.Impact {
		case ImpactHotSnapshot:
			hotCount++
		case ImpactPortRestart:
			portCount++
		case ImpactServiceRestart:
			svcCount++
		}
		for _, p := range ch.Ports {
			portSet[p] = struct{}{}
		}
		for _, s := range ch.Services {
			svcSet[s] = struct{}{}
		}
	}

	for p := range portSet {
		plan.Ports = append(plan.Ports, p)
	}
	sort.Strings(plan.Ports)
	for s := range svcSet {
		plan.Services = append(plan.Services, s)
	}
	sort.Strings(plan.Services)

	var costParts []string
	if hasGlobalDataplaneRestart {
		costParts = append(costParts, "all dataplane ports and active sessions reset")
	} else {
		if len(plan.Ports) > 0 {
			costParts = append(costParts, fmt.Sprintf("port restart on %s", strings.Join(plan.Ports, ", ")))
		}
		costParts = append(costParts, scopedPortCosts...)
	}
	if len(plan.Services) > 0 {
		costParts = append(costParts, fmt.Sprintf("service reload: %s", strings.Join(plan.Services, ", ")))
	}
	plan.RestartCost = strings.Join(costParts, "; ")

	if len(changes) == 0 {
		plan.Summary = "no changes (impact: none)"
	} else {
		var parts []string
		if portCount > 0 {
			parts = append(parts, fmt.Sprintf("%d port-restart", portCount))
		}
		if svcCount > 0 {
			parts = append(parts, fmt.Sprintf("%d service-restart", svcCount))
		}
		if hotCount > 0 {
			parts = append(parts, fmt.Sprintf("%d hot-snapshot", hotCount))
		}
		plan.Summary = fmt.Sprintf("%d change(s) [%s]; max impact: %s",
			len(changes), strings.Join(parts, ", "), plan.MaxImpact)
	}

	return plan
}

// RenderImpactPlan formats an ImpactPlan as concise human-readable text for
// CLI `show | compare impact` and `commit check --impact`.
func RenderImpactPlan(plan *ImpactPlan) string {
	var b strings.Builder
	if plan == nil || len(plan.Changes) == 0 {
		if plan != nil {
			for _, w := range plan.Warnings {
				fmt.Fprintf(&b, "Warning: %s\n", w)
			}
		}
		b.WriteString("No configuration changes (impact: none)\n")
		return b.String()
	}
	fmt.Fprintf(&b, "Commit impact plan: %s\n", plan.Summary)
	if plan.RestartCost != "" {
		fmt.Fprintf(&b, "Estimated blast radius: %s\n", plan.RestartCost)
	}
	for _, w := range plan.Warnings {
		fmt.Fprintf(&b, "Warning: %s\n", w)
	}
	for _, ch := range plan.Changes {
		var sym string
		switch ch.Verb {
		case "add":
			sym = "+"
		case "delete":
			sym = "-"
		default:
			sym = "~"
		}
		line := fmt.Sprintf("  %s [%s] %s (%s)", sym, ch.Impact, ch.Path, ch.Kind)
		if ch.RestartWhy != "" {
			if ch.RestartCost != "" {
				line += fmt.Sprintf(" — %s; %s", ch.RestartWhy, ch.RestartCost)
			} else {
				line += fmt.Sprintf(" — %s", ch.RestartWhy)
			}
		}
		b.WriteString(line)
		b.WriteByte('\n')
	}
	return b.String()
}

func effectiveTreeForImpactForNode(t *ConfigTree, nodeID int) (*ConfigTree, impactEffectiveDiag) {
	if t == nil {
		return &ConfigTree{}, impactEffectiveDiag{}
	}
	// #19599: always operate on an owned deep copy so an all-active tree that
	// falls back on group-expansion failure never aliases the caller's tree
	// when annotations are stripped.
	eff := t.cloneForExpansion()
	// #20123: run the same compact-stanza normalization (pre-group) and
	// interface-range expansion (post-group) that the compiler executes so
	// brace-elided interfaces/routing-instances and interface-range edits are
	// classified on the effective tree shape rather than raw AST syntax.
	normalizeCompactStanzas(eff)
	return expandEffectiveNormalizedTreeForImpact(eff, nodeID)
}

func expandEffectiveNormalizedTreeForImpact(eff *ConfigTree, nodeID int) (*ConfigTree, impactEffectiveDiag) {
	if eff == nil {
		return &ConfigTree{}, impactEffectiveDiag{}
	}
	expanded := eff.Clone()
	var diag impactEffectiveDiag
	if nodeID >= 0 {
		if err := expanded.ExpandGroupsWithVars(map[string]string{"node": fmt.Sprintf("node%d", nodeID)}); err == nil {
			eff = expanded
		} else {
			diag.groupErr = err
		}
	} else {
		if _, err := expanded.ExpandGroupsNodeFallback15031(false); err == nil {
			eff = expanded
		} else {
			diag.groupErr = err
		}
	}
	diag.rangeWarnings, diag.rangeErr = expandInterfaceRanges(eff)
	expandPackedInterfaceBodiesForImpact(eff)
	stripAnnotationsForImpact(eff.Children)
	return eff, diag
}

// expandPackedInterfaceBodiesForImpact unfolds packed tails remaining on
// interface and unit nodes after normalizeCompactStanzas (for example
// `interfaces ge-0/0/0 mtu 1500;` -> `interfaces { ge-0/0/0 { mtu 1500; } }`)
// using the same schema-backed packedBodyChildren helper the compiler calls,
// so braced and brace-elided interface spellings compare and classify
// identically (#20123).
func expandPackedInterfaceBodiesForImpact(eff *ConfigTree) {
	if eff == nil || schemaInterfaces == nil || schemaInterfaces.wildcard == nil {
		return
	}
	ifSchema := schemaInterfaces.wildcard
	unitSchema := ifSchema.children["unit"]
	for _, root := range eff.FindChildren("interfaces") {
		for _, ifNode := range root.Children {
			if ifNode == nil || len(ifNode.Keys) == 0 {
				continue
			}
			if len(ifNode.Keys) > 1 {
				if children, dec := packedBodyChildrenWithDecline(ifNode, ifSchema); !dec.declined && len(children) > 0 {
					markSynthesizedLeavesForImpact(children)
					ifNode.Children = children
					ifNode.Keys = append([]string(nil), ifNode.Keys[:1]...)
					ifNode.KeysQuoted = nil
					ifNode.KeysBracketed = nil
					ifNode.BracketedClosed = false
					ifNode.IsLeaf = false
				}
			}
			if unitSchema == nil {
				continue
			}
			for _, child := range ifNode.Children {
				if child == nil || len(child.Keys) <= 2 || child.Keys[0] != "unit" {
					continue
				}
				if children, dec := packedBodyChildrenWithDecline(child, unitSchema); !dec.declined && len(children) > 0 {
					markSynthesizedLeavesForImpact(children)
					child.Children = children
					child.Keys = append([]string(nil), child.Keys[:2]...)
					child.KeysQuoted = nil
					child.KeysBracketed = nil
					child.BracketedClosed = false
					child.IsLeaf = false
				}
			}
		}
	}
}

func markSynthesizedLeavesForImpact(nodes []*Node) {
	for _, n := range nodes {
		if n == nil {
			continue
		}
		if len(n.Children) == 0 {
			n.IsLeaf = true
		} else {
			n.IsLeaf = false
			markSynthesizedLeavesForImpact(n.Children)
		}
	}
}

func stripAnnotationsForImpact(nodes []*Node) {
	for _, n := range nodes {
		if n == nil {
			continue
		}
		n.Annotation = ""
		if len(n.Children) > 0 {
			stripAnnotationsForImpact(n.Children)
		}
	}
}

func diffVerb(oNodes, nNodes []*Node) string {
	switch {
	case len(oNodes) == 0:
		return "add"
	case len(nNodes) == 0:
		return "delete"
	default:
		return "modify"
	}
}

func makeHotChange(kind, path string, oNodes, nNodes []*Node) ImpactChange {
	return ImpactChange{
		Kind:   kind,
		Verb:   diffVerb(oNodes, nNodes),
		Path:   path,
		Impact: ImpactHotSnapshot,
	}
}

func diffInterfacesImpact(oRoots, nRoots []*Node) []ImpactChange {
	oIfaces := collectNamedChildren(oRoots)
	nIfaces := collectNamedChildren(nRoots)
	names := sortedUnionKeys(oIfaces, nIfaces)

	var out []ImpactChange
	for _, ifName := range names {
		oNodes := oIfaces[ifName]
		nNodes := nIfaces[ifName]
		if canonicalNodesText(oNodes) == canonicalNodesText(nNodes) {
			continue
		}
		path := "interfaces " + ifName
		switch {
		case len(oNodes) == 0:
			out = append(out, ImpactChange{
				Kind:        "interface",
				Verb:        "add",
				Path:        path,
				Impact:      ImpactPortRestart,
				PortRestart: true,
				Ports:       []string{ifName},
				RestartWhy:  "new interface port",
				RestartCost: fmt.Sprintf("port %s initialized in dataplane", ifName),
			})
		case len(nNodes) == 0:
			out = append(out, ImpactChange{
				Kind:        "interface",
				Verb:        "delete",
				Path:        path,
				Impact:      ImpactPortRestart,
				PortRestart: true,
				Ports:       []string{ifName},
				RestartWhy:  "interface port removed",
				RestartCost: fmt.Sprintf("port %s torn down; active sessions on port reset", ifName),
			})
		default:
			portAttrs := changedPortAttributes(oNodes, nNodes)
			if len(portAttrs) > 0 {
				out = append(out, ImpactChange{
					Kind:        "interface",
					Verb:        "replace",
					Path:        path,
					Impact:      ImpactPortRestart,
					PortRestart: true,
					Ports:       []string{ifName},
					RestartWhy:  "port " + strings.Join(portAttrs, ", ") + " changed",
					RestartCost: fmt.Sprintf("port %s reconfigured; brief link/queue reset", ifName),
				})
			} else {
				out = append(out, ImpactChange{
					Kind:   "interface",
					Verb:   "modify",
					Path:   path,
					Impact: ImpactHotSnapshot,
				})
			}
		}
	}
	return out
}

func changedPortAttributes(oIfaceNodes, nIfaceNodes []*Node) []string {
	oProps := groupChildrenOfNodes(oIfaceNodes)
	nProps := groupChildrenOfNodes(nIfaceNodes)
	propNames := sortedUnionKeys(oProps, nProps)

	attrSet := make(map[string]struct{})
	for _, p := range propNames {
		if canonicalNodesText(oProps[p]) == canonicalNodesText(nProps[p]) {
			continue
		}
		if portRestartIfaceAttrs[p] {
			attrSet[p] = struct{}{}
			continue
		}
		if p == "unit" {
			oUnits := collectUnitNodes(oProps[p])
			nUnits := collectUnitNodes(nProps[p])
			for _, uName := range sortedUnionKeys(oUnits, nUnits) {
				oUAttrs := collectUnitRestartAttrs(oUnits[uName])
				nUAttrs := collectUnitRestartAttrs(nUnits[uName])
				for _, up := range sortedUnionKeys(oUAttrs, nUAttrs) {
					if oUAttrs[up] != nUAttrs[up] {
						attrSet["unit "+up] = struct{}{}
					}
				}
			}
		}
	}
	attrs := make([]string, 0, len(attrSet))
	for a := range attrSet {
		attrs = append(attrs, a)
	}
	sort.Strings(attrs)
	return attrs
}

func diffSystemImpact(oRoots, nRoots []*Node, oldFull, newFull *ConfigTree, topSNMPChanged bool) []ImpactChange {
	oProps := groupChildrenOfNodes(oRoots)
	nProps := groupChildrenOfNodes(nRoots)
	names := sortedUnionKeys(oProps, nProps)
	directSNMPChanged := topSNMPChanged || canonicalNodesText(oProps["snmp"]) != canonicalNodesText(nProps["snmp"])

	var out []ImpactChange
	for _, prop := range names {
		oNodes := oProps[prop]
		nNodes := nProps[prop]
		if canonicalNodesText(oNodes) == canonicalNodesText(nNodes) {
			continue
		}
		switch {
		case dataplaneSystemAttrs[prop]:
			out = append(out, ImpactChange{
				Kind:        "dataplane",
				Verb:        diffVerb(oNodes, nNodes),
				Path:        "system " + prop,
				Impact:      ImpactPortRestart,
				PortRestart: true,
				RestartWhy:  "dataplane engine " + prop + " changed",
				RestartCost: "dataplane workers restarted; all ports brief flap and active sessions reset",
			})
		case prop == "services":
			out = append(out, diffSystemServicesImpact(oNodes, nNodes)...)
		case prop == "snmp":
			out = append(out, ImpactChange{
				Kind:        "services-snmp",
				Verb:        diffVerb(oNodes, nNodes),
				Path:        "system snmp",
				Impact:      ImpactServiceRestart,
				Services:    []string{"snmpd"},
				RestartWhy:  "SNMP agent configuration changed",
				RestartCost: "SNMP daemon reloaded",
			})
		case prop == "processes":
			// #20701: `system processes snmpd disable` transitions start or
			// stop a configured SNMP agent; classify effective snmpd enablement
			// transitions as ImpactServiceRestart deduplicated against direct
			// SNMP stanza changes.
			oldConf, oldDis := treeSNMPEffectiveState(oldFull)
			newConf, newDis := treeSNMPEffectiveState(newFull)
			oldEnabled := oldConf && !oldDis
			newEnabled := newConf && !newDis
			if oldDis != newDis && oldEnabled != newEnabled {
				if !directSNMPChanged {
					out = append(out, ImpactChange{
						Kind:        "services-snmp",
						Verb:        diffVerb(oNodes, nNodes),
						Path:        "system processes snmpd",
						Impact:      ImpactServiceRestart,
						Services:    []string{"snmpd"},
						RestartWhy:  "SNMP process enablement changed",
						RestartCost: "SNMP daemon stopped or started",
					})
				}
			} else {
				out = append(out, makeHotChange("system", "system "+prop, oNodes, nNodes))
			}
		default:
			out = append(out, makeHotChange("system", "system "+prop, oNodes, nNodes))
		}
	}
	return out
}

func diffSystemServicesImpact(oRoots, nRoots []*Node) []ImpactChange {
	oSvcs := groupChildrenOfNodes(oRoots)
	nSvcs := groupChildrenOfNodes(nRoots)
	names := sortedUnionKeys(oSvcs, nSvcs)

	var out []ImpactChange
	for _, svc := range names {
		oNodes := oSvcs[svc]
		nNodes := nSvcs[svc]
		if canonicalNodesText(oNodes) == canonicalNodesText(nNodes) {
			continue
		}
		path := "system services " + svc
		switch svc {
		case "web-management":
			out = append(out, ImpactChange{
				Kind:        "services-web-management",
				Verb:        diffVerb(oNodes, nNodes),
				Path:        path,
				Impact:      ImpactServiceRestart,
				Services:    []string{"web-management"},
				RestartWhy:  "web-management listener, TLS, or api-auth settings changed",
				RestartCost: "REST/web API listener reconciled",
			})
		case "ssh":
			out = append(out, ImpactChange{
				Kind:        "services-ssh",
				Verb:        diffVerb(oNodes, nNodes),
				Path:        path,
				Impact:      ImpactServiceRestart,
				Services:    []string{"sshd"},
				RestartWhy:  "SSH daemon configuration changed",
				RestartCost: "sshd reloaded; existing SSH sessions preserved",
			})
		case "dhcp-local-server", "dhcpv6-local-server":
			out = append(out, ImpactChange{
				Kind:        "services-dhcp",
				Verb:        diffVerb(oNodes, nNodes),
				Path:        path,
				Impact:      ImpactServiceRestart,
				Services:    []string{"dhcp-server"},
				RestartWhy:  "DHCP server configuration changed",
				RestartCost: "DHCP server listener reloaded",
			})
		default:
			out = append(out, makeHotChange("system-services", path, oNodes, nNodes))
		}
	}
	return out
}

func diffSecurityImpact(oRoots, nRoots []*Node) []ImpactChange {
	oProps := groupChildrenOfNodes(oRoots)
	nProps := groupChildrenOfNodes(nRoots)
	names := sortedUnionKeys(oProps, nProps)

	var out []ImpactChange
	for _, prop := range names {
		oNodes := oProps[prop]
		nNodes := nProps[prop]
		if canonicalNodesText(oNodes) == canonicalNodesText(nNodes) {
			continue
		}
		path := "security " + prop
		switch prop {
		case "ike", "ipsec":
			out = append(out, ImpactChange{
				Kind:        "security-ipsec",
				Verb:        diffVerb(oNodes, nNodes),
				Path:        path,
				Impact:      ImpactServiceRestart,
				Services:    []string{"ipsec"},
				RestartWhy:  "IPsec/IKE (" + prop + ") configuration changed",
				RestartCost: "strongSwan/charon IKE/IPsec configuration reloaded",
			})
		case "zones":
			out = append(out, diffSecurityZonesImpact(oNodes, nNodes)...)
		default:
			out = append(out, makeHotChange("security-"+prop, path, oNodes, nNodes))
		}
	}
	return out
}

func diffProtocolsImpact(prefix string, oRoots, nRoots []*Node) []ImpactChange {
	oProtos := groupChildrenOfNodes(oRoots)
	nProtos := groupChildrenOfNodes(nRoots)
	names := sortedUnionKeys(oProtos, nProtos)

	var out []ImpactChange
	for _, proto := range names {
		oNodes := oProtos[proto]
		nNodes := nProtos[proto]
		if canonicalNodesText(oNodes) == canonicalNodesText(nNodes) {
			continue
		}
		path := prefix + " " + proto
		switch proto {
		case "bgp":
			out = append(out, ImpactChange{
				Kind:        "protocols-bgp",
				Verb:        diffVerb(oNodes, nNodes),
				Path:        path,
				Impact:      ImpactServiceRestart,
				Services:    []string{"frr-bgpd"},
				RestartWhy:  "BGP routing protocol configuration changed",
				RestartCost: "FRR bgpd configuration reloaded",
			})
		case "ospf", "ospf3":
			out = append(out, ImpactChange{
				Kind:        "protocols-ospf",
				Verb:        diffVerb(oNodes, nNodes),
				Path:        path,
				Impact:      ImpactServiceRestart,
				Services:    []string{"frr-ospfd"},
				RestartWhy:  "OSPF routing protocol (" + proto + ") configuration changed",
				RestartCost: "FRR ospfd configuration reloaded",
			})
		case "rip":
			out = append(out, ImpactChange{
				Kind:        "protocols-rip",
				Verb:        diffVerb(oNodes, nNodes),
				Path:        path,
				Impact:      ImpactServiceRestart,
				Services:    []string{"frr-ripd"},
				RestartWhy:  "RIP routing protocol configuration changed",
				RestartCost: "FRR ripd configuration reloaded",
			})
		case "isis":
			out = append(out, ImpactChange{
				Kind:        "protocols-isis",
				Verb:        diffVerb(oNodes, nNodes),
				Path:        path,
				Impact:      ImpactServiceRestart,
				Services:    []string{"frr-isisd"},
				RestartWhy:  "IS-IS routing protocol configuration changed",
				RestartCost: "FRR isisd configuration reloaded",
			})
		default:
			out = append(out, makeHotChange("protocols-"+proto, path, oNodes, nNodes))
		}
	}
	return out
}

func diffRoutingInstancesImpact(oRoots, nRoots []*Node) []ImpactChange {
	oInsts := collectNamedChildren(oRoots)
	nInsts := collectNamedChildren(nRoots)
	names := sortedUnionKeys(oInsts, nInsts)

	var out []ImpactChange
	for _, riName := range names {
		oNodes := oInsts[riName]
		nNodes := nInsts[riName]
		if canonicalNodesText(oNodes) == canonicalNodesText(nNodes) {
			continue
		}
		basePath := "routing-instances " + riName
		oProps := groupChildrenOfNodes(oNodes)
		nProps := groupChildrenOfNodes(nNodes)
		for _, prop := range sortedUnionKeys(oProps, nProps) {
			op, np := oProps[prop], nProps[prop]
			if canonicalNodesText(op) == canonicalNodesText(np) {
				continue
			}
			switch prop {
			case "protocols":
				out = append(out, diffProtocolsImpact(basePath+" protocols", op, np)...)
			case "forwarding-options":
				out = append(out, diffForwardingOptionsImpactWithPrefix(basePath+" forwarding-options", op, np)...)
			case "instance-type", "interface":
				out = append(out, ImpactChange{
					Kind:        "routing-instance",
					Verb:        diffVerb(op, np),
					Path:        basePath + " " + prop,
					Impact:      ImpactPortRestart,
					PortRestart: true,
					RestartWhy:  "routing-instance " + prop + " changed",
					RestartCost: fmt.Sprintf("VRF %s interface/table binding reconciled", riName),
				})
			default:
				out = append(out, makeHotChange("routing-instance", basePath+" "+prop, op, np))
			}
		}
	}
	return out
}

func diffChassisImpact(oRoots, nRoots []*Node) []ImpactChange {
	oProps := groupChildrenOfNodes(oRoots)
	nProps := groupChildrenOfNodes(nRoots)
	var out []ImpactChange
	for _, prop := range sortedUnionKeys(oProps, nProps) {
		op, np := oProps[prop], nProps[prop]
		if canonicalNodesText(op) == canonicalNodesText(np) {
			continue
		}
		if prop == "cluster" {
			out = append(out, ImpactChange{
				Kind:        "chassis-cluster",
				Verb:        diffVerb(op, np),
				Path:        "chassis cluster",
				Impact:      ImpactServiceRestart,
				Services:    []string{"chassis-cluster"},
				RestartWhy:  "chassis cluster HA settings changed",
				RestartCost: "HA cluster control/fabric membership reconciled",
			})
		} else {
			out = append(out, makeHotChange("chassis", "chassis "+prop, op, np))
		}
	}
	return out
}

func diffForwardingOptionsImpact(oRoots, nRoots []*Node) []ImpactChange {
	return diffForwardingOptionsImpactWithPrefix("forwarding-options", oRoots, nRoots)
}

func diffForwardingOptionsImpactWithPrefix(prefix string, oRoots, nRoots []*Node) []ImpactChange {
	oProps := groupChildrenOfNodes(oRoots)
	nProps := groupChildrenOfNodes(nRoots)
	var out []ImpactChange
	for _, prop := range sortedUnionKeys(oProps, nProps) {
		op, np := oProps[prop], nProps[prop]
		if canonicalNodesText(op) == canonicalNodesText(np) {
			continue
		}
		if prop == "dhcp-relay" {
			out = append(out, ImpactChange{
				Kind:        "services-dhcp",
				Verb:        diffVerb(op, np),
				Path:        prefix + " dhcp-relay",
				Impact:      ImpactServiceRestart,
				Services:    []string{"dhcp-relay"},
				RestartWhy:  "DHCP relay configuration changed",
				RestartCost: "DHCP relay daemon reloaded",
			})
		} else {
			out = append(out, makeHotChange("forwarding-options", prefix+" "+prop, op, np))
		}
	}
	return out
}

func diffTopServicesImpact(oRoots, nRoots []*Node) []ImpactChange {
	oProps := groupChildrenOfNodes(oRoots)
	nProps := groupChildrenOfNodes(nRoots)
	var out []ImpactChange
	for _, prop := range sortedUnionKeys(oProps, nProps) {
		op, np := oProps[prop], nProps[prop]
		if canonicalNodesText(op) == canonicalNodesText(np) {
			continue
		}
		if prop == "flow-monitoring" {
			out = append(out, ImpactChange{
				Kind:        "services-flow-export",
				Verb:        diffVerb(op, np),
				Path:        "services flow-monitoring",
				Impact:      ImpactServiceRestart,
				Services:    []string{"flow-exporter"},
				RestartWhy:  "flow-monitoring exporter/template settings changed",
				RestartCost: "NetFlow/IPFIX flow exporter restarted",
			})
		} else {
			out = append(out, makeHotChange("services", "services "+prop, op, np))
		}
	}
	return out
}

// --- AST grouping helpers for impact planning ---

func groupChildrenByName(t *ConfigTree) map[string][]*Node {
	m := make(map[string][]*Node)
	if t == nil {
		return m
	}
	for _, ch := range t.Children {
		if ch == nil || len(ch.Keys) == 0 {
			continue
		}
		m[ch.Keys[0]] = append(m[ch.Keys[0]], ch)
	}
	return m
}

func groupChildrenOfNodes(parents []*Node) map[string][]*Node {
	m := make(map[string][]*Node)
	for _, p := range parents {
		if p == nil {
			continue
		}
		for _, ch := range p.Children {
			if ch == nil || len(ch.Keys) == 0 {
				continue
			}
			m[ch.Keys[0]] = append(m[ch.Keys[0]], ch)
		}
	}
	return m
}

func collectNamedChildren(parents []*Node) map[string][]*Node {
	m := make(map[string][]*Node)
	for _, p := range parents {
		if p == nil {
			continue
		}
		for _, ch := range p.Children {
			if ch == nil || len(ch.Keys) == 0 {
				continue
			}
			key := ch.Keys[0]
			m[key] = append(m[key], ch)
		}
	}
	return m
}

func collectUnitNodes(nodes []*Node) map[string][]*Node {
	m := make(map[string][]*Node)
	for _, n := range nodes {
		if n == nil || len(n.Keys) == 0 {
			continue
		}
		key := strings.Join(n.Keys, " ")
		if len(n.Keys) >= 2 {
			key = n.Keys[0] + " " + n.Keys[1]
		}
		m[key] = append(m[key], n)
	}
	return m
}

// collectUnitRestartAttrs extracts canonical representations for every
// port-restarting attribute on logical unit nodes, handling both braced
// children (`unit 0 { vlan-id 100; }`, `unit 0 { vlan-tags ...; }`) and packed
// statements (`unit 0 vlan-id 100;`, `unit 0 vlan-tags ...;`) (#20696).
func collectUnitRestartAttrs(units []*Node) map[string]string {
	parts := make(map[string][]string)
	collectUnitVlanTagAttrs(units, parts)
	for _, u := range units {
		if u == nil {
			continue
		}
		for _, ch := range u.Children {
			if ch == nil || len(ch.Keys) == 0 {
				continue
			}
			attr := ch.Keys[0]
			if attr == "vlan-id" || attr == "inner-vlan-id" || !portRestartUnitAttrs[attr] {
				continue
			}
			parts[attr] = append(parts[attr], strings.TrimSpace(canonicalNodesText([]*Node{ch})))
		}
		if len(u.Keys) >= 3 {
			tail := u.Keys[2:]
			for i := 0; i < len(tail); i++ {
				attr := tail[i]
				if attr == "vlan-id" || attr == "inner-vlan-id" || !portRestartUnitAttrs[attr] {
					continue
				}
				if i+1 < len(tail) && !portRestartUnitAttrs[tail[i+1]] {
					parts[attr] = append(parts[attr], attr+" "+tail[i+1]+";")
					i++
				} else {
					parts[attr] = append(parts[attr], attr+";")
				}
			}
		}
	}
	out := make(map[string]string, len(parts))
	for attr, vals := range parts {
		sort.Strings(vals)
		out[attr] = strings.Join(vals, "\n")
	}
	return out
}

func sortedUnionKeys[V any](a, b map[string]V) []string {
	seen := make(map[string]struct{}, len(a)+len(b))
	for k := range a {
		seen[k] = struct{}{}
	}
	for k := range b {
		seen[k] = struct{}{}
	}
	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func canonicalNodesText(nodes []*Node) string {
	if len(nodes) == 0 {
		return ""
	}
	tmp := &ConfigTree{Children: nodes}
	return tmp.Format()
}
