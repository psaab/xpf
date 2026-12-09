package config

import (
	"fmt"
	"strings"
)

const (
	// maxGroupExpandDepth bounds the TRANSITIVE nested-group recursion —
	// apply-groups inside a group body inside a group body, a chain
	// g1->g2->...->gN (#5194 A3-b2-F1). The `seen` cycle guard only rejects a
	// group that references ITSELF (directly or via a cycle); the #4474 memo
	// only collapses a converging DAG. Neither bounds a shallow-syntax ACYCLIC
	// chain of distinct groups, which recurses one stack frame per link and can
	// exhaust the goroutine stack on commit / HA config-sync. A legitimate Junos
	// config nests apply-groups templates only a handful deep, so this cap sits
	// far above real use yet rejects a generated/pathological chain cleanly with
	// an error instead of crashing.
	maxGroupExpandDepth = 64
	// maxGroupExpandWork bounds the TOTAL number of group expansions performed
	// across one ExpandGroups call (every context, every nesting level). It
	// catches a wide shallow fan-out that stays under the depth cap but still
	// performs unbounded work, and is a backstop for the depth cap itself.
	maxGroupExpandWork = 100000
)

// groupExpandBudget carries the total-work counter shared across the whole
// expansion recursion (depth is passed by value per nested-group level).
type groupExpandBudget struct {
	work int // group expansions performed so far
	// promoted9855 records the dst nodes promoteLeafPeerForPackedGroup9855
	// promoted during this expansion (#9855). A promotion turns a leaf peer
	// into a two-key container, which leafListPeer can no longer select —
	// so a successive same-keyword group leaf must resolve against the
	// promoted node (raw match) or be suppressed (master suppressed it via
	// the pre-promotion leaf), never adopted beside it as a twin. The
	// budget struct is already the per-expansion shared state, so the set
	// rides here rather than as a tenth mergeNodes parameter; checks are
	// siblings-only, so entries from other levels never interfere.
	promoted9855 map[*Node]bool
	// groupDefaultPolicyBlocks12823 tracks default-policy stanzas — block and
	// flat-leaf spellings — adopted from a group during this expansion (#12823
	// blocks, #12923 leaves). It distinguishes them from authored inline
	// destinations without overloading #9862 exclusion provenance.
	groupDefaultPolicyBlocks12823 map[*Node]bool
	// groupRootLoginLeaves14447 tracks root-login leaves adopted from a
	// group during this expansion (#14447), like the default-policy set.
	groupRootLoginLeaves14447 map[*Node]bool
	// groupAPIAuthScalarApplyID tracks api-auth class/expires leaves (and
	// packed named api-auth leaves carrying them) adopted during a single
	// group application, keyed to that application's ID (#19257).
	groupAPIAuthScalarApplyID map[*Node]uint64
	apiAuthWildcardScopeMap   map[apiAuthWildcardScopeKey]uint64
	currentAPIAuthApplyID     uint64
	nextAPIAuthApplyID        uint64
	nextAPIAuthWildcardOwner  uint64
	// applyLevelByNode15033 records, per node pointer, the origin LEVEL
	// of the apply-groups application that adopted it (#15033): the
	// hierarchy depth (len(ancestorPath)) at which that application sits.
	// A top-level apply therefore tags its whole adopted subtree 0 even
	// where merge routing carries leaves deeper; an application at a
	// nested hierarchy (e.g. under interfaces ge-0/0/0) tags its subtree
	// with that deeper level. Group-tagged locals record/adjust this per
	// application; recursive container merges inherit it unchanged, so
	// a later DEEPER application may replace such a node while inline
	// nodes (absent) never yield.
	applyLevelByNode15033 map[*Node]int
	applyOriginLevel15033 int
	// adoptedRouteFilters14741 records route-filter member identities
	// already adopted by the #14416 arm during this expansion, keyed by
	// the destination `from` level (ancestor path + inline peer member
	// identity; see routeFilterLevelKey14741). #14741: one group body is
	// merged once per same-keyed destination container (#9802 fan-out
	// routes the same body into every policy-statement/term/from twin
	// at a level), and each merge sees only its own twin's children —
	// so the per-merge routeFilterMemberExists14416 check cannot see
	// the sibling adopted into the OTHER twin, and the member lands
	// twice when the compiler later folds the twins' from bags. This
	// per-expansion record makes the second adoption a no-op while a
	// genuinely distinct member still adopts. Distinct levels never
	// collide: the ancestor path carries the term identity.
	adoptedRouteFilters14741 map[string]map[string]bool
}

// charge accounts n units of expansion work and reports when the budget is
// exhausted (#6767).
//
// Before this, work was charged ONCE per `apply-groups <name>` reference
// resolved, and mergeNodes — which does the actual cloning and merging — took
// no budget at all. A wildcard group container is merged into EVERY matching
// destination container, so the real cost is the (wildcard node x matching
// container) product, and a config with a handful of apply-groups references
// could build a quadratic AST while charging a handful of units.
func (b *groupExpandBudget) charge(n int) error {
	b.work += n
	if b.work > maxGroupExpandWork {
		return fmt.Errorf("apply-groups expansion exceeds maximum work budget of %d (possible generated or pathological config)", maxGroupExpandWork)
	}
	return nil
}

// noteAdopted15033 records that node n was adopted into the tree by the
// apply-groups application at hierarchy depth level (#15033).
func (b *groupExpandBudget) noteAdopted15033(n *Node, level int) {
	if b.applyLevelByNode15033 == nil {
		b.applyLevelByNode15033 = make(map[*Node]int)
	}
	b.applyLevelByNode15033[n] = level
}

// noteAdoptedDst15033 tags nodes currently in dst that this merge adopted
// (identity diff against the pre-merge snapshot), covering every arm.
func (b *groupExpandBudget) noteAdoptedDst15033(dst []*Node, level int, before map[*Node]bool) {
	for _, n := range dst {
		if !before[n] {
			b.tagNewSubtree15033(n, level)
		}
	}
}

// tagNewSubtree15033 tags n and its untagged descendants at level,
// preserving tags already set (e.g. a replacement's deeper level).
func (b *groupExpandBudget) tagNewSubtree15033(n *Node, level int) {
	if _, tagged := b.applyLevelByNode15033[n]; !tagged {
		b.noteAdopted15033(n, level)
	}
	for _, c := range n.Children {
		b.tagNewSubtree15033(c, level)
	}
}

// expandLeafFamily9855 returns the single node itself; packed-peer family
// expansion is handled by promoteLeafPeerForPackedGroup9855 at merge time.
func expandLeafFamily9855(peer *Node) []*Node { return []*Node{peer} }

// shallowerAdoptedPeer15033 reports whether dst holds a peer for s whose
// entire subtree was adopted by an apply-groups application strictly
// shallower than level. Inline peers are absent from the map and never
// qualify; group-adopted containers are absent too (they merge
// recursively and their leaves are handled one level down).
func (b *groupExpandBudget) shallowerAdoptedPeer15033(dst []*Node, s *Node, level int) (*Node, string, bool) {
	if len(b.applyLevelByNode15033) == 0 {
		return nil, "", false
	}
	key := ""
	if len(s.Keys) > 0 {
		key = s.Keys[0]
	}
	var peer *Node
	if groupZoneLeaf9831(nil, s) {
		peer = zoneGroupLeafPeer9831(nil, dst, s)
	} else if namedPeer, identity := namedLeafPeer9859(nil, dst, s); identity {
		peer = namedPeer
	} else {
		peer = leafListPeer(dst, key)
	}
	if peer == nil || peer == s {
		return nil, key, false
	}
	lvl, ok := b.applyLevelByNode15033[peer]
	if !ok || lvl >= level {
		return nil, key, false
	}
	if peer.IsLeaf {
		family := []*Node{peer}
		if expanded := expandLeafFamily9855(peer); len(expanded) > 0 {
			family = expanded
		}
		for _, member := range family {
			if ml, ok := b.applyLevelByNode15033[member]; !ok || ml >= level {
				return nil, key, false
			}
		}
	} else {
		if len(peer.Keys) == 1 {
			for _, member := range expandLeafFamily9855(peer) {
				if member == peer {
					continue
				}
				if ml, ok := b.applyLevelByNode15033[member]; !ok || ml >= level {
					return nil, key, false
				}
			}
		}
		if len(peer.Children) > 0 {
			return nil, key, false
		}
	}
	return peer, key, true
}

// replaceAdoptedPeer15033 swaps the shallower adopted peer for s in dst
// (nested wins) and records s at the deeper level.
func (b *groupExpandBudget) replaceAdoptedPeer15033(dst *[]*Node, peer, s *Node, level int) {
	for i, d := range *dst {
		if d == peer {
			(*dst)[i] = s
			break
		}
	}
	if b.applyLevelByNode15033 == nil {
		b.applyLevelByNode15033 = make(map[*Node]int)
	}
	if peer.IsLeaf {
		for _, member := range expandLeafFamily9855(peer) {
			delete(b.applyLevelByNode15033, member)
		}
	} else {
		delete(b.applyLevelByNode15033, peer)
		for _, member := range expandLeafFamily9855(peer) {
			delete(b.applyLevelByNode15033, member)
		}
	}
	b.applyLevelByNode15033[s] = level
}

// countNodes is the size of a subtree forest, used to charge the budget for a
// clone BEFORE performing it — so a pathological fan-out is refused rather than
// materialised and then noticed.
func countNodes(nodes []*Node) int {
	n := 0
	for _, x := range nodes {
		if x == nil {
			continue
		}
		n += 1 + countNodes(x.Children)
	}
	return n
}

// ExpandGroups resolves all "apply-groups" references in the tree.
// It collects group definitions from the "groups" stanza, then for each
// "apply-groups <name>" node, clones the referenced group's children and
// merges them into the parent. After expansion, both "groups" and
// "apply-groups" nodes are removed from the tree.
func (t *ConfigTree) ExpandGroups() error {
	return t.expandGroups(false, nil)
}

// ExpandGroupsTagged is like ExpandGroups but tags each inherited node
// with InheritedFrom set to the group name, for "| display inheritance".
func (t *ConfigTree) ExpandGroupsTagged() error {
	return t.expandGroups(true, nil)
}

// ExpandGroupsWithVars is like ExpandGroups but resolves ${var} references
// in apply-groups names before lookup. This supports Junos-style per-node
// group selection, e.g. apply-groups "${node}" with vars {"node": "node0"}.
func (t *ConfigTree) ExpandGroupsWithVars(vars map[string]string) error {
	return t.expandGroups(false, vars)
}

// ExpandGroupsWithVarsTagged is ExpandGroupsWithVars with the
// ExpandGroupsTagged provenance marking: each inherited node carries
// InheritedFrom. The node-aware compile entry needs both the ${node}
// resolution and the #9854 coalescing provenance.
func (t *ConfigTree) ExpandGroupsWithVarsTagged(vars map[string]string) error {
	return t.expandGroups(true, vars)
}

// treeHasNodeVarApplyGroups15031 reports whether any apply-groups
// statement in the tree names a group through the literal ${node}
// placeholder (any key position, matching how appendApplyGroupNames
// reads statement keys and block-spelling members). Callers that would
// otherwise expand without vars first and retry with node=node0 on the
// SAME (now partially merged) tree use this to expand exactly once —
// see ExpandGroupsNodeFallback15031.
func treeHasNodeVarApplyGroups15031(nodes []*Node) bool {
	for _, n := range nodes {
		if n == nil {
			continue
		}
		if n.Name() == "apply-groups" {
			for _, name := range appendApplyGroupNames(nil, n, nil) {
				if strings.Contains(name, "${node}") {
					return true
				}
			}
		}
		if treeHasNodeVarApplyGroups15031(n.Children) {
			return true
		}
	}
	return false
}

// ExpandGroupsNodeFallback15031 expands t exactly once for the generic
// (node-less) compile: with the ${node} -> node0 vars when the tree
// references a group through ${node}, and without vars otherwise. It
// returns usedFallback=true when the vars expansion ran.
//
// #15031: the previous shape — ExpandGroups[Tagged] first, and on an
// `undefined group "${node}"` error a retry with vars on the SAME tree —
// was not atomic. The failed first pass had already merged every group
// applied before the ${node} reference (and stripped those apply-groups
// nodes) into the caller's tree, so the retry never re-merged them and
// the group-provenance budget (#12823/#12923) was reset: a second
// group's default-policy met the first group's already-adopted stanza
// as if it were authored inline, took the inline-wins override, and the
// pair the #11821/#11367/#12821 gates judge never materialized. A
// standalone (nodeID<0) commit therefore accepted a default-policy
// conflict the fresh node0 compile rejects — permit-first failed open.
// Expanding once, on a clone when a retry would be needed, makes the
// generic result Format-identical to the fresh node0 expansion.
func (t *ConfigTree) ExpandGroupsNodeFallback15031(tagged bool) (usedFallback bool, err error) {
	expandPlain := t.ExpandGroups
	expandVars := func() error {
		return t.ExpandGroupsWithVars(map[string]string{"node": "node0"})
	}
	if tagged {
		expandPlain = t.ExpandGroupsTagged
		expandVars = func() error {
			return t.ExpandGroupsWithVarsTagged(map[string]string{"node": "node0"})
		}
	}
	if !treeHasNodeVarApplyGroups15031(t.Children) {
		// No ${node} reference: a single plain pass, exactly as before.
		// An undefined-group error here names some other group and is
		// returned unwrapped-for-retry by the caller.
		return false, expandPlain()
	}
	// A ${node} reference exists, so the plain pass would partially
	// merge and then fail. Run it on a throwaway clone only to learn
	// whether the vars expansion is what this tree needs: if the plain
	// pass succeeds (e.g. a group literally named "${node}" is defined),
	// reproduce that success on the real tree; if it fails for any
	// reason OTHER than the undefined ${node} group, the vars pass
	// would fail differently (masking or altering the real error), so
	// reproduce the plain failure exactly. Only the undefined-${node}
	// failure — the fallback's documented trigger — expands with vars,
	// and it expands t fresh, never the partially merged clone.
	probe := t.Clone()
	probePlain := probe.ExpandGroups
	if tagged {
		probePlain = probe.ExpandGroupsTagged
	}
	plainErr := probePlain()
	if plainErr == nil {
		return false, expandPlain()
	}
	if !strings.Contains(plainErr.Error(), `undefined group "${node}"`) {
		// The plain pass fails on this tree for a reason the vars pass
		// must not hide (a genuinely undefined group, a cycle, a budget
		// refusal). Re-run it on t so the caller sees the identical
		// error from the identical path.
		return false, expandPlain()
	}
	if err := expandVars(); err != nil {
		return false, err
	}
	return true, nil
}

// resolveVars replaces ${key} placeholders in s with values from vars.
func resolveVars(s string, vars map[string]string) string {
	if vars == nil {
		return s
	}
	for k, v := range vars {
		s = strings.ReplaceAll(s, "${"+k+"}", v)
	}
	return s
}

func (t *ConfigTree) expandGroups(tagInherited bool, vars map[string]string) error {
	// Collect group definitions: groups { <name> { ... } }
	groups := make(map[string]*Node)
	for _, child := range t.Children {
		if child.Name() == "groups" {
			for _, g := range child.Children {
				if len(g.Keys) < 1 {
					continue
				}
				name := g.Keys[0]
				if len(g.Keys) > 1 {
					name = g.Keys[1]
				}
				groups[name] = g
			}
		}
	}

	// If no groups defined, just strip any stale apply-groups references.
	if len(groups) == 0 {
		return t.stripApplyGroups(vars)
	}

	// Recursively resolve apply-groups at all levels.
	// The nil ancestorPath means we're at the top level. The memo map is
	// created once here and threaded through the whole recursion so a group
	// reachable via many paths (a converging DAG) is expanded ONCE (#4474).
	// haveExcept gates ALL #9862 machinery (provenance tagging, exclusion
	// accumulation, nested filtering): without a single `apply-groups-except`
	// in the tree, expansion is bit-identical to #9422.
	haveExcept := treeHasApplyGroupsExcept9862(t.Children)
	if err := expandGroupsRecursive(&t.Children, groups, nil, nil, make(map[string][]*Node), tagInherited, vars, 0, &groupExpandBudget{}, haveExcept, false); err != nil {
		return err
	}

	// Remove the "groups" stanza itself.
	filtered := make([]*Node, 0, len(t.Children))
	for _, child := range t.Children {
		if child.Name() != "groups" {
			filtered = append(filtered, child)
		}
	}
	t.Children = filtered

	return nil
}

// ancestorPathKey serializes an ancestor context path ([][]string) into a
// stable string for the group-expansion memo (#4474). Control-char separators
// (\x1e between path elements, \x1f between the keys of one element) keep it
// collision-free — config tokens never contain those bytes.
func ancestorPathKey(ancestorPath [][]string) string {
	if len(ancestorPath) == 0 {
		return ""
	}
	var b strings.Builder
	for i, keys := range ancestorPath {
		if i > 0 {
			b.WriteByte('\x1e')
		}
		for j, k := range keys {
			if j > 0 {
				b.WriteByte('\x1f')
			}
			b.WriteString(k)
		}
	}
	return b.String()
}

// tagNodesInherited recursively sets InheritedFrom on all nodes.
func tagNodesInherited(nodes []*Node, groupName string) {
	for _, n := range nodes {
		n.InheritedFrom = groupName
		tagNodesInherited(n.Children, groupName)
	}
}

// stripApplyGroups walks the tree after group expansion and returns an error
// if any apply-groups node still references an undefined group. vars is used
// to resolve ${var} placeholders in group names for error messages.
func (t *ConfigTree) stripApplyGroups(vars map[string]string) error {
	return stripApplyGroupsInNodes(t.Children, vars)
}

func stripApplyGroupsInNodes(nodes []*Node, vars map[string]string) error {
	for _, child := range nodes {
		if child.Name() == "apply-groups" {
			name := firstApplyGroupName(child, vars)
			return fmt.Errorf("apply-groups references undefined group %q", name)
		}
		if !child.IsLeaf {
			if err := stripApplyGroupsInNodes(child.Children, vars); err != nil {
				return err
			}
		}
	}
	return nil
}

func firstApplyGroupName(n *Node, vars map[string]string) string {
	if len(n.Keys) > 1 {
		return resolveVars(n.Keys[1], vars)
	}
	for _, member := range n.Children {
		for _, key := range member.Keys {
			if key != "" {
				return resolveVars(key, vars)
			}
		}
	}
	return ""
}

// appendApplyGroupNames appends names carried on either the statement's keys
// (inline and bracket-list spellings) or its leaf-list children (block spelling).
func appendApplyGroupNames(into []string, n *Node, vars map[string]string) []string {
	for _, key := range n.Keys[1:] {
		into = append(into, resolveVars(key, vars))
	}
	for _, member := range n.Children {
		for _, key := range member.Keys {
			if key != "" {
				into = append(into, resolveVars(key, vars))
			}
		}
	}
	return into
}

// walkGroupToContext walks a group definition's tree to match the ancestor
// context path. Each element of ancestorPath is the Keys slice of a parent
// node from root to the current level. Returns the union of children from all
// matching nodes at the deepest context, or nil if no subtree matches.
// Wildcard matching in group keys is supported at every path element.
func walkGroupToContext(groupChildren []*Node, ancestorPath [][]string) []*Node {
	current := groupChildren
	for i, pathKeys := range ancestorPath {
		var next []*Node
		matched := false
		ownsNext := false
		for _, child := range current {
			// #15716: a packed group leaf (`system services ssh
			// root-login allow;`) is a leaf, but it names the context
			// node in its Keys. Unpack it to its braced shape so the
			// walk can descend into it instead of skipping it.
			if child.IsLeaf {
				if synth := synthesizePackedSystemRootLogin15716(child); synth != nil && keysEqual(synth.Keys, pathKeys) {
					if !matched {
						next = synth.Children
						matched = true
						continue
					}
					if !ownsNext {
						next = append([]*Node(nil), next...)
						ownsNext = true
					}
					next = append(next, synth.Children...)
				}
				continue
			}
			// Exact match, wildcard match (group keys may contain <*>),
			// canonical WireGuard peer key equivalence (#19563), or canonical
			// BGP neighbor IP equivalence (#19444).
			if keysEqual(child.Keys, pathKeys) || keysMatchWildcard(pathKeys, child.Keys) ||
				wireguardPeerKeysMatch(ancestorPath[:i], pathKeys, child.Keys) ||
				bgpNeighborKeysMatch(ancestorPath[:i], pathKeys, child.Keys) {
				if !matched {
					next = child.Children
					matched = true
					continue
				}
				// The one-match path can use its children directly. Once the
				// second match appears, copy before appending so the union never
				// writes into a source container's backing array.
				if !ownsNext {
					next = append([]*Node(nil), next...)
					ownsNext = true
				}
				next = append(next, child.Children...)
			}
		}
		if !matched {
			return nil // group doesn't have matching subtree at this context
		}
		current = next
	}
	return current
}

// expandGroupsRecursive processes apply-groups nodes within a node list,
// then recurses into all children to handle nested apply-groups.
// ancestorPath tracks the key path from root to the current level, enabling
// groups to be walked down to the matching context for nested apply-groups.
// seen tracks group names being expanded to detect circular references.
// memo caches the fully-expanded body of a group keyed by (name, ancestor
// context) so a converging DAG expands each group once (#4474 fan-out fix).
// If tagInherited is true, merged nodes get InheritedFrom set to the group name.
// vars provides ${var} replacements for group names (may be nil).
// haveExcept gates the #9862 provenance tagging: with no `apply-groups-except`
// in the tree, clones stay untagged and every filter below keeps all.
type applyGroupReference15033 struct {
	name    string
	markers []string
}

func expandGroupsRecursive(nodes *[]*Node, groups map[string]*Node, ancestorPath [][]string, seen map[string]bool, memo map[string][]*Node, tagInherited bool, vars map[string]string, depth int, budget *groupExpandBudget, haveExcept bool, deferWildcards bool) error {
	if depth > maxGroupExpandDepth {
		return fmt.Errorf("apply-groups nesting exceeds maximum depth of %d (possible generated or pathological config)", maxGroupExpandDepth)
	}
	var applyRefs []applyGroupReference15033
	for _, n := range *nodes {
		if n.Name() == "apply-groups" {
			markers := duplicateBlockMergeMarkers9023(n)
			for _, name := range appendApplyGroupNames(nil, n, vars) {
				applyRefs = append(applyRefs, applyGroupReference15033{name: name, markers: markers})
			}
		}
	}
	// #15033: expand deeper (nested) levels first — they are more specific
	// in Junos and must win over this level's groups. Inline children are
	// already present; this level's groups merge afterwards and yield to
	// both inline and deeper-adopted leaves.
	if err := expandLevelRefs15033(nodes, groups, ancestorPath, seen, memo, tagInherited, vars, depth, budget, haveExcept, deferWildcards, applyRefs); err != nil {
		return err
	}
	filtered := make([]*Node, 0, len(*nodes))
	for _, n := range *nodes {
		if n.Name() != "apply-groups" {
			filtered = append(filtered, n)
		}
	}
	*nodes = filtered
	// Containers adopted by this level's merge may carry their own
	// apply-groups (or hold nested ones from the group body); expand them.
	for _, n := range *nodes {
		if len(ancestorPath) == 0 && n.Name() == "groups" {
			continue
		}
		if !n.IsLeaf && len(n.Children) > 0 {
			childPath := make([][]string, len(ancestorPath)+1)
			copy(childPath, ancestorPath)
			childPath[len(ancestorPath)] = n.Keys
			if err := expandGroupsRecursive(&n.Children, groups, childPath, seen, memo, tagInherited, vars, depth, budget, haveExcept, deferWildcards); err != nil {
				return err
			}
		}
	}
	return nil
}

// expandLevelRefs15033 expands the apply-groups references collected at
// one hierarchy level (extracted from expandGroupsRecursive for #15033:
// the recursion now visits children before/after this level's merge).
// Memoization (#4474), seen cycle guard (#4474/#5194), budget (#5194) and
// nested-group fixed-point expansion (#4474) behave exactly as before.
func expandLevelRefs15033(nodes *[]*Node, groups map[string]*Node, ancestorPath [][]string, seen map[string]bool, memo map[string][]*Node, tagInherited bool, vars map[string]string, depth int, budget *groupExpandBudget, haveExcept bool, deferWildcards bool, applyRefs []applyGroupReference15033) error {
	for _, ref := range applyRefs {
		name := ref.name
		g, ok := groups[name]
		if !ok {
			return fmt.Errorf("apply-groups references undefined group %q", name)
		}
		budget.work++
		if budget.work > maxGroupExpandWork {
			return fmt.Errorf("apply-groups expansion exceeds maximum work budget of %d (possible generated or pathological config)", maxGroupExpandWork)
		}
		memoKey := name + "\x00" + ancestorPathKey(ancestorPath)
		if cached, hit := memo[memoKey]; hit {
			if cached != nil {
				if err := budget.charge(countNodes(cached)); err != nil {
					return err
				}
				body := cloneNodes(cached)
				markDefaultPolicyGroupBlocks12823(budget, ancestorPath, body)
				markGroupRootLoginLeaves14447(budget, ancestorPath, body)
				appendDuplicateBlockMergeMarkersToLeaves9023(body, ref.markers)
				prevOrigin15033 := budget.applyOriginLevel15033
				budget.applyOriginLevel15033 = len(ancestorPath)
				prevAPIAuthApplyID := budget.beginAPIAuthApplyScope()
				markGroupAPIAuthScalarLeaves(budget, ancestorPath, body, budget.currentAPIAuthApplyID)
				err := mergeNodes(nodes, body, ancestorPath, budget, name, vars, nil, haveExcept, deferWildcards)
				budget.currentAPIAuthApplyID = prevAPIAuthApplyID
				budget.applyOriginLevel15033 = prevOrigin15033
				if err != nil {
					return err
				}
			}
			continue
		}
		if seen == nil {
			seen = make(map[string]bool)
		}
		if seen[name] {
			return fmt.Errorf("apply-groups circular reference: group %q", name)
		}
		seen[name] = true
		var srcChildren []*Node
		if len(ancestorPath) == 0 {
			srcChildren = g.Children
		} else {
			srcChildren = walkGroupToContext(g.Children, ancestorPath)
		}
		var expanded []*Node
		if srcChildren != nil {
			cloned := cloneNodes(srcChildren)
			if tagInherited {
				tagNodesInherited(cloned, name)
			}
			markDefaultPolicyGroupBlocks12823(budget, ancestorPath, cloned)
			markGroupRootLoginLeaves14447(budget, ancestorPath, cloned)
			stampGroupAPIAuthWildcardOwner(budget, cloned)
			if haveExcept {
				addNodeContrib9862(cloned, []string{name})
			}
			// Nested-group template: expand the group's OWN apply-groups
			// to a fixed point BEFORE merging, so nested content is
			// inherited rather than dropped (#4474); seen breaks cycles.
			if err := expandGroupsRecursive(&cloned, groups, ancestorPath, seen, memo, tagInherited, vars, depth+1, budget, haveExcept, true); err != nil {
				return err
			}
			expanded = cloned
		}
		memo[memoKey] = cloneNodes(expanded)
		if expanded != nil {
			body := expanded
			if len(ref.markers) > 0 {
				body = cloneNodes(expanded)
				appendDuplicateBlockMergeMarkersToLeaves9023(body, ref.markers)
			}
			markDefaultPolicyGroupBlocks12823(budget, ancestorPath, body)
			markGroupRootLoginLeaves14447(budget, ancestorPath, body)
			prevOrigin15033 := budget.applyOriginLevel15033
			budget.applyOriginLevel15033 = len(ancestorPath)
			prevAPIAuthApplyID := budget.beginAPIAuthApplyScope()
			markGroupAPIAuthScalarLeaves(budget, ancestorPath, body, budget.currentAPIAuthApplyID)
			err := mergeNodes(nodes, body, ancestorPath, budget, name, vars, nil, haveExcept, deferWildcards)
			budget.currentAPIAuthApplyID = prevAPIAuthApplyID
			budget.applyOriginLevel15033 = prevOrigin15033
			if err != nil {
				return err
			}
		}
		delete(seen, name)
	}
	return nil
}

// mergeNodes merges src (apply-group) nodes into dst (inline stanza) at the
// schema level named by ancestorPath (the Keys path from root to this level,
// same convention expandGroupsRecursive threads for group context walking).
// For container nodes with matching keys, children are merged recursively.
//
// apply-groups inheritance is TYPED per Junos, not shape-based (#4070):
//   - LEAF-LIST statement (schema `multi:true && children==nil`, e.g.
//     name-server, policy `match application` / `source-address`, firewall
//     `from protocol`, routing export/import chains): the group's members are
//     inherited IN ADDITION to the inline members — UNION. Inline members keep
//     precedence and order; group members not already present are appended,
//     deduplicated. This holds across BOTH AST shapes (collapsed leaf and block
//     container) on either side, and yields exactly ONE node for the key.
//     Repeated same-key inline statements stay separate sibling nodes, so
//     the union deduplicates over ALL of them and appends to the LAST:
//     inline `a`, `b` plus group `c` yields [a b c], and a group member
//     equal to a later inline member is not duplicated (#16541).
//   - SCALAR leaf (host-name, ...): inline OVERRIDES the group value (the
//     explicit stanza wins via first-match ordering — unchanged).
//   - Unmodeled leaf (not resolvable in setSchema): OVERRIDE, the safe
//     non-regressing fallback (matches the incremental schema-coverage posture).
//
// Before #4070 the merge keyed on AST SHAPE — collapsed+collapsed OVERRODE,
// block+block UNIONED — so an inline `match application junos-http` that
// inherited a group's `match application junos-https` silently DROPPED
// junos-https (fable-164 L-8), narrowing a `then deny` to junos-http only.
// excluded accumulates the vars-resolved `apply-groups-except` names from this
// level and every ancestor level of THIS merge's descent (#9862): the
// exclusion reads "here and below", so an ancestor's exclusion filters the
// kept containers' children. Each call descends on its own copy
// (cloneExceptSet9862); sibling destinations never share the map. A fresh
// application from expandGroupsRecursive starts from nil — accumulation never
// crosses application boundaries, so an explicitly re-applied group below an
// exclusion still applies, exactly as #9422.
func mergeNodes(dst *[]*Node, src []*Node, ancestorPath [][]string, budget *groupExpandBudget, group string, vars map[string]string, excluded map[string]bool, haveExcept bool, deferWildcards bool) error {
	// #9422: `apply-groups-except <group>` at THIS hierarchy level stops the
	// named group's inheritance here and below. Checking at every merge level
	// (rather than pre-pruning the group body once) is what makes it correct
	// for a `<*>` group key, whose one source subtree fans out into every
	// matching destination container — those containers may disagree about
	// whether they exclude the group, and the wildcard branch below recurses
	// into each with its OWN children as dst.
	//
	// #9862: the outer (merged) group keeps its veto EXACTLY. A veto at any
	// level prunes the descent, so membership in the accumulated set is
	// equivalent to the old per-level check — and nested contributors filter
	// per node below only when the outer application proceeds.
	level := excluded
	if haveExcept {
		level = collectExceptNames9862(*dst, vars, cloneExceptSet9862(excluded))
	}
	if level[group] {
		return nil
	}
	// #15033: snapshot dst identities so every adopted node is tagged at
	// this application's hierarchy level, covering all merge arms.
	before15033 := make(map[*Node]bool, len(*dst))
	for _, n := range *dst {
		before15033[n] = true
	}
	defer budget.noteAdoptedDst15033(*dst, budget.applyOriginLevel15033, before15033)
	// #15033: snapshot every descendant list so leaves adopted at any
	// depth are tagged at the application level that merged them,
	// however many container-routing hops the merge took. Tag with the
	// merge's own len(ancestorPath): the nested application sits deeper
	// in the tree, so its merges carry a longer ancestorPath.
	descBefore15033 := make(map[*Node]map[*Node]bool)
	var snap15033 func(nodes []*Node)
	snap15033 = func(nodes []*Node) {
		for _, n := range nodes {
			if n == nil || n.IsLeaf {
				continue
			}
			m := make(map[*Node]bool, len(n.Children))
			for _, c := range n.Children {
				m[c] = true
			}
			descBefore15033[n] = m
			snap15033(n.Children)
		}
	}
	snap15033(*dst)
	defer func() {
		for n, before := range descBefore15033 {
			budget.noteAdoptedDst15033(n.Children, budget.applyOriginLevel15033, before)
		}
	}()
	for _, s := range src {
		// #6767: one unit per source node MERGED, so a deep group subtree is
		// bounded by its own size rather than by the single reference that
		// pulled it in. Charged BEFORE the #9862 filter below: skipped nodes
		// cost their visit; only vetoed (unvisited) subtrees stay uncharged,
		// exactly as the #9422 vetoes. No charge line in this function moved.
		if err := budget.charge(1); err != nil {
			return err
		}
		// #9862: leaf filter for nested contributors. The outer group passed
		// its veto above, so this drops only nodes a nested exclusion names.
		// Leaves are atomic; containers route or adopt as shells when a
		// descendant survives. With no exclusions on the path this is one
		// length check per node.
		if contribExcluded9862(s, group, level) && (s.IsLeaf || !subtreeSurvives9862(s, group, level)) {
			continue
		}
		// #10053: a nested union carries contributor ownership per member.
		// Filter it before either leaf adoption or mergeLeafListInto so a
		// collapsed Keys list and a block child list cannot ride through an
		// exclusion atomically.
		if haveExcept && len(level) > 0 && len(s.Keys) > 0 &&
			(isLeafListSchema(ancestorPath, s.Keys[0]) ||
				isGroupReplacePortSchema(ancestorPath, s.Keys[0])) &&
			!filterLeafListMembers9862(s, level) {
			continue
		}
		markers := duplicateBlockMergeMarkersAtNode9023(s)
		if !s.IsLeaf && len(markers) > 0 {
			s.duplicateBlockMergeMarkers9023 = nil
			if len(s.Children) == 0 {
				appendDuplicateBlockMergeMarkers9023(s, markers)
			} else {
				appendDuplicateBlockMergeMarkersToLeaves9023(s.Children, markers)
			}
		}
		// #14424: address-book `address` identity (Keys[1]) — same-name
		// merges into the inline node, different name adopts (below).
		if s.IsLeaf && isAddressBookAddress14424(ancestorPath, s) {
			if addressBookPeer14424(*dst, s) != nil {
				handled, err := mergeAddressBookGroupInto14424(dst, s, ancestorPath, budget, group, vars, level, haveExcept, deferWildcards)
				if err != nil {
					return err
				}
				if handled {
					continue
				}
			}
			// Different name: adopt as a new instance (never keyword-suppress).
			*dst = append(*dst, s)
			continue
		}
		if !s.IsLeaf && isAddressBookAddress14424(ancestorPath, s) {
			handled, err := addressBookGroupContainerHandled14424(dst, s, ancestorPath, budget, group, vars, level, haveExcept, deferWildcards)
			if err != nil {
				return err
			}
			if handled {
				continue
			}
			// #14967: no inline peer, but an earlier group may already have
			// adopted a same-name address here. Route the pair through the
			// same conflict recording instead of adopting beside it (which
			// folded first-group-wins with no diagnostic).
			if addressBookPeer14424(*dst, s) != nil {
				handled, err := mergeAddressBookGroupInto14424(dst, s, ancestorPath, budget, group, vars, level, haveExcept, deferWildcards)
				if err != nil {
					return err
				}
				if handled {
					continue
				}
			}
		}
		// #16548: a packed group leaf whose identity span carries a
		// wildcard (`interface <*> authentication ...;`) is the braced
		// wildcard container wearing a leaf's shape. Split it at its
		// identity span and merge the braced equivalent through the
		// wildcard branch below, so it fans out to every matching
		// destination (or, matching nothing, invents nothing) instead of
		// being adopted literally as a phantom instance named `<*>`.
		if braced := packedWildcardLeafBraced16548(ancestorPath, s); braced != nil {
			braced.apiAuthWildcardScope = s.apiAuthWildcardScope
			if haveExcept {
				contrib := s.fromGroups
				if len(contrib) == 0 {
					contrib = []string{group}
				}
				addNodeContrib9862(braced.Children, contrib)
			}
			appendDuplicateBlockMergeMarkersToLeaves9023(braced.Children, markers)
			if err := budget.charge(countNodes(braced.Children)); err != nil {
				return err
			}
			if err := mergeNodes(dst, []*Node{braced}, ancestorPath, budget, group, vars, level, haveExcept, deferWildcards); err != nil {
				return err
			}
			continue
		}
		if s.IsLeaf {
			// #19257: unpack zero-arg packed api-auth container leaves
			// (`system services web-management api-auth ...;`, `api-auth ...;`)
			// into braced containers so mixed packed/braced and split-sibling
			// api-auth merges resolve through the unified container and scalar
			// paths.
			if synth := synthesizePackedAPIAuthContainer(ancestorPath, s); synth != nil {
				if haveExcept {
					contrib := s.fromGroups
					if len(contrib) == 0 {
						contrib = []string{group}
					}
					addNodeContrib9862([]*Node{synth}, contrib)
				}
				appendDuplicateBlockMergeMarkersToLeaves9023([]*Node{synth}, markers)
				if err := budget.charge(countNodes(synth.Children)); err != nil {
					return err
				}
				markGroupAPIAuthScalarLeaves(budget, appendPath(ancestorPath, synth.Keys), synth.Children, budget.currentAPIAuthApplyID)
				if err := mergeNodes(dst, []*Node{synth}, ancestorPath, budget, group, vars, level, haveExcept, deferWildcards); err != nil {
					return err
				}
				continue
			}
			// #15716: a group packed `system services ssh root-login
			// <val>;` leaf at the top level has no leaf peer (the inline
			// `system` is a braced container). Synthesise its braced shape
			// and merge it so the value reaches the compiler and gate.
			if isRootLoginLeaf14447(ancestorPath, s) {
				if synth := synthesizePackedSystemRootLogin15716(s); synth != nil {
					if err := budget.charge(countNodes([]*Node{synth})); err != nil {
						return err
					}
					markGroupRootLoginLeaves14447(budget, ancestorPath, []*Node{synth})
					if err := mergeNodes(dst, []*Node{synth}, ancestorPath, budget, group, vars, level, haveExcept, deferWildcards); err != nil {
						return err
					}
					continue
				}
			}
			// #14433 / #19331: expand packed statement-level `then` runs on
			// both dst peers and src into individual child nodes and merge via
			// container recursion so inline-wins precedence, accept/reject
			// conflicts (#14433), next conflicts (#15259/#11780), and trailing
			// from/to clauses (#11779) all survive.
			if peer := policyStatementThenPeer14433(ancestorPath, *dst, s); peer != nil && peer != s {
				expandPolicyStatementThenPeers19331(*dst)
				synth := synthesizeExpandedPolicyStatementThen19331(s)
				if haveExcept {
					contrib := s.fromGroups
					if len(contrib) == 0 {
						contrib = []string{group}
					}
					addNodeContrib9862([]*Node{synth}, contrib)
				}
				appendDuplicateBlockMergeMarkersToLeaves9023([]*Node{synth}, markers)
				if err := budget.charge(countNodes(synth.Children)); err != nil {
					return err
				}
				if err := mergeNodes(dst, []*Node{synth}, ancestorPath, budget, group, vars, level, haveExcept, deferWildcards); err != nil {
					return err
				}
				continue
			}
			key := ""
			if len(s.Keys) > 0 {
				key = s.Keys[0]
			}
			var peer *Node
			if groupZoneLeaf9831(ancestorPath, s) {
				// #9831: a group zone statement names ONE zone, so its
				// inline peer is the statement naming that zone, not any
				// statement sharing the keyword.
				peer = zoneGroupLeafPeer9831(ancestorPath, *dst, s)
			} else {
				namedPeer, identity := namedLeafPeer9859(ancestorPath, *dst, s)
				if identity {
					// #9859: a named-container leaf matches only the
					// inline statement naming the same instance. A nil peer
					// here is intentional: it means this is a different
					// instance, which must be adopted instead of dropped by
					// keyword-only matching. Bracketed interface addresses
					// are the exception: their value tail is a list, so the
					// dedicated union route selects a peer by membership.
					peer = namedPeer
				} else {
					// Value-list, scalar, and unresolvable shapes retain
					// the legacy keyword-peer behavior.
					peer = leafListPeer(*dst, key)
				}
			}
			// #12923: the inline-wins override below also fired when the winning
			// peer was itself adopted from an earlier apply-group: two groups'
			// default-policy actions then resolved by order alone and
			// permit-first failed open with no stanza pair for #11821/#12821
			// to see. Adopt the later group's stanza beside the adopted peer
			// instead; the duplicate-stanza gates reject distinct actions
			// (identical repeats stay legal), and an authored inline peer is
			// unmarked, so inline still wins silently (#12823).
			if peer != nil && isDefaultPolicyGroupStanza12923(ancestorPath, s) &&
				budget.groupDefaultPolicyBlocks12823[peer] {
				markGroupDefaultPolicyStanza12923(budget, ancestorPath, s)
				*dst = append(*dst, s)
				continue
			}
			if peer != nil && isRootLoginLeaf14447(ancestorPath, s) &&
				budget.groupRootLoginLeaves14447[peer] {
				markGroupRootLoginLeaf14447(budget, ancestorPath, s)
				*dst = append(*dst, s)
				continue
			}
			if shouldAdoptAPIAuthScalarBeside(budget, ancestorPath, peer, s) {
				markGroupAPIAuthScalarNode(budget, ancestorPath, s)
				budget.tagNewSubtree15033(s, budget.applyOriginLevel15033)
				*dst = append(*dst, s)
				continue
			}
			// #14425: a group routing-term terminal (then accept/reject,
			// accept/reject inside then, or packed term ... then X) must
			// materialize beside ANY peer terminal — authored inline or
			// group-adopted — so the compiler accumulates both actions
			// and the strict gate rejects distinct actions. Without this
			// the inline-wins override silently dropped the group action.
			if peer != nil && isRoutingTermThenAction14425(ancestorPath, s) {
				*dst = append(*dst, s)
				continue
			}
			// #15259: a group routing-term `then next ...` beside any
			// peer must likewise materialise so the #11780 gate judges
			// next-policy vs terminal (and malformed next) identically
			// in both group/inline directions. Without this the
			// inline-wins override silently dropped the group flow
			// control and only the inline terminal survived.
			if peer != nil && isRoutingTermThenNextPolicy15259(ancestorPath, s) {
				*dst = append(*dst, s)
				continue
			}
			if bracketedPeer := bracketedAddressPeer9859(ancestorPath, *dst, s); bracketedPeer != nil &&
				mergeBracketedAddressInto9859(ancestorPath, *dst, bracketedPeer, s) {
				appendDuplicateBlockMergeMarkersToLeaves9023([]*Node{bracketedPeer}, markers)
				continue
			}
			if peer != nil {
				// #14419: same-name as-path — inline wins; different-name
				// as-path must adopt, not be dropped by keyword peer.
				if asPathIsDefinition14419(ancestorPath, s) {
					if asPathSameNameInlinePeer14419(ancestorPath, *dst, s) != nil {
						continue
					}
					*dst = append(*dst, s)
					continue
				}
				if zoneLeafHasApplyMacroTail13112(peer) && groupPackedLeafBody(ancestorPath, s) != nil {
					// #13112: the exact macro tail is inert. Remove it before
					// promoting this leaf, or zone readers treat the merged
					// group body as apply-macro payload and hide enforcement.
					promoteZoneMacroLeaf13112(peer)
					peer.IsLeaf = false
				}

				// #7648: a COMPACT group leaf whose key names a schema
				// CONTAINER, matched against a container peer, is the block
				// spelling wearing a leaf's shape. Expand it and merge, so the
				// two spellings of one group produce one outcome. The override
				// decision then happens one level down against the expanded
				// child, so an inline value still wins.
				if !peer.IsLeaf {
					body := groupPackedLeafBody(ancestorPath, s)
					// Canonical alias peers can receive successive packed
					// bodies (for example vrrp-group 01 after 1). Mark
					// synthesized terminals so their scalar children take
					// the same inline-wins leaf path as the first promotion.
					if body != nil && (canonicalAliasLeaf9859(ancestorPath, s) || isAPIAuthNamedPackedLeaf(ancestorPath, s)) {
						markSynthTerminals9855(body)
					}
					if body == nil {
						// #12530: a tail outside the schema grammar merges as
						// one leaf under the same peer. One level down it meets
						// the peer's own same-instance children (an inline
						// `unit 0`) and apply-groups-except, exactly as an
						// expanded body does, instead of being overridden away
						// before post-expansion gates can see it.
						body = groupPackedLeafUnmodelledTail(ancestorPath, s)
					}
					if body != nil {
						// #9862: the synthesized body carries s's provenance, so a
						// nested group's packed leaf filters as nested below. The
						// fallback covers only the impossible untagged case.
						if haveExcept {
							contrib := s.fromGroups
							if len(contrib) == 0 {
								contrib = []string{group}
							}
							addNodeContrib9862(body, contrib)
						}
						appendDuplicateBlockMergeMarkersToLeaves9023(body, markers)
						if err := budget.charge(countNodes(body)); err != nil {
							return err
						}
						if err := mergeNodes(&peer.Children, body,
							appendPath(ancestorPath, peer.Keys), budget, group, vars, level, haveExcept, deferWildcards); err != nil {
							return err
						}
						continue
					}
				}
				// A same-key node already exists inline. UNION when the
				// statement is a pure value-list leaf-list, or a range-free
				// groupReplace PORT leaf (#14423); otherwise OVERRIDE
				// (skip the group value — inline wins). Scalars, args>=2
				// multi-token leaves, groupReplace operation leaves, and
				// range-bearing leaves all take the override path.
				if leafListUnionEligible(ancestorPath, key, peer, s) ||
					groupReplacePortUnionEligible(ancestorPath, key, peer, s) {
					// #16541: dedup over ALL same-key siblings and append to
					// the LAST one, so group members follow every inline
					// member ([a b c], never [a c b] or [a b b]). Eligibility
					// was decided on the selected peer; the sibling form
					// only retargets where appended members land.
					target := peer
					if eligiblePeer := lastLeafListPeer16541(*dst, key); eligiblePeer != nil {
						target = eligiblePeer
					}
					mergeLeafListIntoSiblings16541(leafListPeers16541(*dst, key), s)
					appendDuplicateBlockMergeMarkersToLeaves9023([]*Node{target}, markers)
				} else if body, ok := promoteLeafPeerForPackedGroup9855(ancestorPath, peer, s); ok {
					// #9855: a PACKED group leaf naming the same instance as an
					// inline LEAF peer. Promoting the peer to its braced shape
					// and merging the expanded tail makes the two spellings of
					// one group produce one outcome; the override decision
					// happens one level down, so an inline value still wins.
					// #14422: the synthesized body carries s's provenance, so a
					// nested group's packed leaf filters as nested below. Mirror
					// of the #7648 container-peer tagging above.
					if haveExcept {
						contrib := s.fromGroups
						if len(contrib) == 0 {
							contrib = []string{group}
						}
						addNodeContrib9862(body, contrib)
					}
					budget.notePromoted9855(peer)
					// #15716: if the peer was group-adopted and s carries a
					// packed root-login tail, the synthesized root-login child
					// in body inherits group provenance so a later group's
					// conflicting value adopts beside it for the #14447 gate.
					propagatePackedGroupRootLogin14447(budget, ancestorPath, peer, s, body)
					propagatePackedGroupAPIAuthScalar(budget, ancestorPath, peer)
					appendDuplicateBlockMergeMarkersToLeaves9023(body, markers)
					if err := budget.charge(countNodes(body)); err != nil {
						return err
					}
					if err := mergeNodes(&peer.Children, body,
						appendPath(ancestorPath, peer.Keys), budget, group, vars, level, haveExcept, deferWildcards); err != nil {
						return err
					}
				} else if cpeer, cbody, ok := sameInstanceContainerPeer9855(ancestorPath, *dst, s); ok {
					// #9855: the leaf peer names another instance, but a
					// same-instance container (promoted earlier in this merge
					// or authored braced) is also present — merge there instead
					// of dropping the tail.
					// #14422: see the promote path above.
					if haveExcept {
						contrib := s.fromGroups
						if len(contrib) == 0 {
							contrib = []string{group}
						}
						addNodeContrib9862(cbody, contrib)
					}
					appendDuplicateBlockMergeMarkersToLeaves9023(cbody, markers)
					if err := budget.charge(countNodes(cbody)); err != nil {
						return err
					}
					if err := mergeNodes(&cpeer.Children, cbody,
						appendPath(ancestorPath, cpeer.Keys), budget, group, vars, level, haveExcept, deferWildcards); err != nil {
						return err
					}
				} else if isApplicationTermLeaf14434(ancestorPath, s) {
					// #14434: an applications `term` leaf is an opaque
					// packed instance (children==nil), so none of the
					// unions/promotions above can reach it. Same-name
					// leaf peer → merge bodies with inline-wins (group
					// `alg` tail preserved); no same-name leaf peer →
					// adopt the distinct term beside the inline peer.
					// A container peer is deliberately not merged
					// here: that adopt-beside shape keeps twinning
					// into the collision gate.
					if tpeer := applicationTermPeer14434(*dst, s); tpeer != nil {
						mergeApplicationTermLeaves14434(tpeer, s)
						appendDuplicateBlockMergeMarkersToLeaves9023([]*Node{tpeer}, markers)
					} else if !applicationTermExists14434(*dst, s) {
						*dst = append(*dst, s)
					}
				} else if isRouteFilterORMember14416(ancestorPath, s) &&
					!routeFilterMemberExists14416(*dst, s) &&
					!budget.routeFilterAlreadyAdopted14741(ancestorPath, peer, s) {
					// #14416: route-filter is a schema-documented OR-member
					// list (args:2, multi) that leafListUnionEligible cannot
					// union (args<=1 gate) and the packed promotions cannot
					// reach (children==nil). Adopt a distinct group member
					// beside the inline peer as a sibling leaf — the shape
					// repeated inline route-filters already compile from —
					// instead of dropping it to the override. A duplicate
					// full member keeps the drop below.
					// #14741: the same group body is merged once per
					// same-keyed destination container (#9802 fan-out), and
					// each merge sees only its own twin's children, so the
					// per-merge existence check above cannot see a sibling
					// adopted into another twin of the same `from` level.
					// The per-expansion record keyed on the destination
					// level suppresses that second adoption; the compiler
					// folds the twins' from bags, so one copy is the
					// correct count.
					budget.recordRouteFilterAdopted14741(ancestorPath, peer, s)
					*dst = append(*dst, s)
				} else if prefixListDefinitionInstanceDiffers14417(ancestorPath, peer, s) {
					// #14417: a packed prefix-list definition leaf whose
					// instance name (Keys[1]) differs from the inline peer
					// is a different named object, not the same statement.
					// Adopt it beside the peer so both definitions compile;
					// same-name leaves keep the override above and union
					// via the compiler #2641 loop when adopted/merged.
					*dst = append(*dst, s)
				}
				// #15033: nested (deeper) apply-groups beats a shallower
				// adopted peer for scalars and non-union leaves; inline
				// and same/shallower peers keep first-wins above.
				if rpeer, rkey, ok := budget.shallowerAdoptedPeer15033(*dst, s, budget.applyOriginLevel15033); ok &&
					!leafListUnionEligible(ancestorPath, rkey, rpeer, s) &&
					!groupReplacePortUnionEligible(ancestorPath, rkey, rpeer, s) {
					budget.replaceAdoptedPeer15033(dst, rpeer, s, budget.applyOriginLevel15033)
					pruneShallowerAPIAuthScalarSiblings(budget, ancestorPath, dst, s, rkey)
					markGroupDefaultPolicyStanza12923(budget, ancestorPath, s)
					markGroupRootLoginLeaf14447(budget, ancestorPath, s)
					markGroupAPIAuthScalarNode(budget, ancestorPath, s)
				}
				continue
			}
			// #9855: no leaf peer, but a packed group leaf still merges into a
			// same-instance container — a peer this merge already promoted, or
			// an inline braced stanza. Without this a second packed leaf for
			// the instance adopts beside the first and twins the node. Zones,
			// value lists, and different qualified instances keep the adopt
			// below, except that canonical/value-list/unqualified successive
			// leaves after a promotion remain suppressed as the base suppressed
			// them (suppressSuccessiveLeaf9855).
			if cpeer, cbody, ok := sameInstanceContainerPeer9855(ancestorPath, *dst, s); ok {
				// #14422: see the promote path above.
				if haveExcept {
					contrib := s.fromGroups
					if len(contrib) == 0 {
						contrib = []string{group}
					}
					addNodeContrib9862(cbody, contrib)
				}
				appendDuplicateBlockMergeMarkersToLeaves9023(cbody, markers)
				if err := budget.charge(countNodes(cbody)); err != nil {
					return err
				}
				if err := mergeNodes(&cpeer.Children, cbody,
					appendPath(ancestorPath, cpeer.Keys), budget, group, vars, level, haveExcept, deferWildcards); err != nil {
					return err
				}
				continue
			}
			// #14419: same-name as-path definition in container shape
			// inline — inline regex wins, drop the group leaf.
			if asPathSameNameInlinePeer14419(ancestorPath, *dst, s) != nil {
				continue
			}
			if suppressSuccessiveLeaf9855(budget, ancestorPath, *dst, s) {
				continue
			}
			// No inline value for this key: adopt the group leaf. #12923: a
			// default-policy leaf carries group provenance so a later group's
			// stanza can pair with it instead of being order-suppressed.
			markGroupDefaultPolicyStanza12923(budget, ancestorPath, s)
			markGroupRootLoginLeaf14447(budget, ancestorPath, s)
			markGroupAPIAuthScalarNode(budget, ancestorPath, s)
			s.apiAuthWildcardScope = 0
			budget.tagNewSubtree15033(s, budget.applyOriginLevel15033)
			*dst = append(*dst, s)
			continue
		}

		// Check if source keys contain wildcards (<*>).
		if keysContainWildcard(s.Keys) {
			if deferWildcards {
				// #9862 still applies to an inner wildcard's concrete
				// descendants. Defer only destination matching; prune
				// contributors already vetoed at this merge level before
				// carrying the wildcard outward.
				s.Children = pruneExcluded9862(s.Children, group, level)
				// #10054: nested-group pre-expansion has no real
				// destination yet. Preserve the wildcard node itself;
				// the outer merge must fan it out against real instances.
				if err := budget.charge(countNodes([]*Node{s}) - 1); err != nil {
					return err
				}
				*dst = append(*dst, s)
				continue
			}
			// Wildcard merge: apply to all matching containers in dst.
			for _, d := range *dst {
				// #15032: a brace-elided interface instance is a packed
				// leaf; promote it to its braced shape first so the
				// wildcard can bind by name as it does for the braced
				// spelling. Bare leaves have no tail and stay for #9838.
				if interfacePackedLeaf15032(ancestorPath, d) &&
					keysMatchWildcard([]string{d.Keys[0]}, s.Keys) {
					promoteInterfacePackedLeaf15032(d)
					budget.notePromoted9855(d)
				}
				matches := keysMatchWildcard(d.Keys, s.Keys)
				if !matches && zoneLeafHasApplyMacroTail13112(d) && len(s.Keys) == 2 {
					matches = keysMatchWildcard(d.Keys[:2], s.Keys)
				}
				// #16543: generalize #9801 — a bare named-instance leaf
				// whose schema slot is a container that compiles from a
				// leaf (OSPF interface, BGP neighbor, RA interface, ...)
				// takes the wildcard exactly like its braced spelling.
				// Top-level interfaces / routing-instances stay excluded
				// (#9838 compiles no instance from their bare leaves).
				bare16543 := bareInstanceLeaf16543(ancestorPath, d)
				if matches && (!d.IsLeaf || bare16543 || zoneLeafTakesWildcard9801(ancestorPath, d)) {
					// #9801: a zone written as a leaf becomes the empty container its
					// braced spelling is, and takes the group the same way.
					// #16543: the same flip for every bare instance leaf
					// that compiles from a leaf (bareInstanceLeaf16543).
					// #9862: when filtering is active the flip waits for an
					// adoption (growth-detect): an all-filtered merge must not
					// reshape the leaf it adds nothing to. mergeNodes only
					// appends, so growth is exactly adoption. Unconditional
					// when filtering is off, exactly as before.
					promoteZoneMacroLeaf13112(d)
					if bare16543 {
						promoteBareInstanceLeaf16543(d)
					}
					leafKids := -1
					if haveExcept {
						leafKids = len(d.Children)
					} else {
						d.IsLeaf = false
					}
					// #6767: THIS is the fan-out. One wildcard source is cloned
					// into every matching destination container, so the cost is
					// the product, not the reference count. Charge the clone's
					// size BEFORE materialising it.
					if err := budget.charge(countNodes(s.Children)); err != nil {
						return err
					}
					cloned := cloneNodes(s.Children)
					prevAPIAuthApplyID := budget.beginAPIAuthWildcardScope(s)
					err := mergeNodes(&d.Children, cloned, appendPath(ancestorPath, d.Keys), budget, group, vars, level, haveExcept, deferWildcards)
					budget.currentAPIAuthApplyID = prevAPIAuthApplyID
					if err != nil {
						return err
					}
					if haveExcept && len(d.Children) > leafKids {
						d.IsLeaf = false
					}
				}
			}
			continue
		}

		// A single-key group container that the schema classifies as a
		// leaf-list is the BLOCK shape of a leaf-list ("name-server { 1; 2; }").
		// UNION its members into an existing inline leaf-list (either shape),
		// rather than recursing as a real hierarchical container. Multi-key
		// containers (["family","inet"]) are never leaf-lists.
		// A range-free groupReplace PORT block (#14423) whose peer is a
		// leaf takes the same union path; a container peer (block/block,
		// incl. a previously adopted group) is decided by #14444 below,
		// which applies the identical range-free-union / range-override
		// rule with its hyphen-aware range predicate.
		if len(s.Keys) == 1 && isLeafListSchema(ancestorPath, s.Keys[0]) {
			if peer := leafListPeer(*dst, s.Keys[0]); peer != nil {
				if leafListUnionEligible(ancestorPath, s.Keys[0], peer, s) ||
					groupReplacePortUnionEligible(ancestorPath, s.Keys[0], peer, s) {
					// #16541: same sibling-wide union as the leaf branch.
					target := peer
					if eligiblePeer := lastLeafListPeer16541(*dst, s.Keys[0]); eligiblePeer != nil {
						target = eligiblePeer
					}
					mergeLeafListIntoSiblings16541(leafListPeers16541(*dst, s.Keys[0]), s)
					appendDuplicateBlockMergeMarkersToLeaves9023([]*Node{target},
						duplicateBlockMergeMarkers9023(s))
				} else if rpeer, rkey, ok := budget.shallowerAdoptedPeer15033(*dst, s, budget.applyOriginLevel15033); ok &&
					!leafListUnionEligible(ancestorPath, rkey, rpeer, s) &&
					!groupReplacePortUnionEligible(ancestorPath, rkey, rpeer, s) {
					// #15033 range/scalar block vs shallower leaf: nested wins.
					budget.replaceAdoptedPeer15033(dst, rpeer, s, budget.applyOriginLevel15033)
				}
				// else OVERRIDE: inline or same/shallower peer wins.
			} else {
				budget.tagNewSubtree15033(s, budget.applyOriginLevel15033)
				*dst = append(*dst, s)
			}
			continue
		}
		if len(s.Keys) == 1 && isGroupReplacePortSchema(ancestorPath, s.Keys[0]) {
			peer := leafListPeer(*dst, s.Keys[0])
			if peer != nil && peer.IsLeaf {
				if groupReplacePortUnionEligible(ancestorPath, s.Keys[0], peer, s) {
					// #16541: same sibling-wide union as the leaf branch.
					target := peer
					if eligiblePeer := lastLeafListPeer16541(*dst, s.Keys[0]); eligiblePeer != nil {
						target = eligiblePeer
					}
					mergeLeafListIntoSiblings16541(leafListPeers16541(*dst, s.Keys[0]), s)
					appendDuplicateBlockMergeMarkersToLeaves9023([]*Node{target},
						duplicateBlockMergeMarkers9023(s))
				}
				continue
			}
			if peer == nil {
				budget.tagNewSubtree15033(s, budget.applyOriginLevel15033)
				*dst = append(*dst, s)
				continue
			}
			// Container peer: fall through to #14444.
		}

		// #14444: a single-key group block whose schema leaf is
		// groupReplace never reaches the generic container merge when
		// an inline peer exists: ports union iff range-free on both
		// sides, everything else overrides. No peer falls through to
		// adoption below. Placed before the sibling-except scope so a
		// vetoed group's block is still dropped by the entry veto
		// above; a scoped veto on this level is honoured by the
		// generic path only when this branch does not handle the node.
		if groupReplaceBlockHandled14444(ancestorPath, dst, s) {
			continue
		}

		// #9422: a same-keyed destination container excludes the group. Checked
		// across ALL same-keyed siblings, not only the one this merge would
		// descend into, because a level spread over two blocks
		// (`system {...} system { apply-groups-except G; ... }`) is one
		// hierarchy level to the operator and to the compiler.
		//
		// #9862: the sibling scan becomes a union scope for the descent below.
		// Veto-if-outer is exactly the old check (the entry veto already passed,
		// so the outer name can only come from the union); nested contributors
		// then filter against the level's whole union, since same-keyed twins
		// are ONE level. Only plain containers consult siblings — leaves,
		// wildcards, and leaf-list blocks keep their entry-level check alone,
		// exactly as before.
		scope := level
		if haveExcept {
			scope = collectSiblingExceptNames9862(*dst, s.Keys, vars, cloneExceptSet9862(level))
			for _, alias := range canonicalWireguardPeerContainers(ancestorPath, *dst, s.Keys) {
				scope = collectExceptNames9862(alias.Children, vars, scope)
			}
			for _, alias := range canonicalBGPNeighborContainers(ancestorPath, *dst, s.Keys) {
				scope = collectExceptNames9862(alias.Children, vars, scope)
			}
		}
		if scope[group] {
			continue
		}
		if contribExcluded9862(s, group, scope) && !subtreeSurvives9862(s, group, scope) {
			continue
		}
		if bracketedPeer := bracketedAddressPeer9859(ancestorPath, *dst, s); bracketedPeer != nil {
			// The source container itself was charged on entry. Charge its
			// chained address children before the union mutates the peer.
			if err := budget.charge(countNodes(s.Children)); err != nil {
				return err
			}
			if mergeBracketedAddressInto9859(ancestorPath, *dst, bracketedPeer, s) {
				continue
			}
		}

		// CoS shaping-rate remains a scalar even when its optional burst-size
		// body makes the parsed node a container: a different inline rate wins.
		if legacyScalarContainerOverride9859(ancestorPath, *dst, s) {
			continue
		}
		// #12823: an authored inline block-value leaf is a higher-precedence
		// choice than the corresponding group block. Do not append the
		// group's choice child, which would create a false #11367 ambiguity.
		// Choices inherited from another group remain mergeable so genuine
		// group-group ambiguity is still rejected.
		if defaultPolicyGroupBlockOverride12823(budget, ancestorPath, *dst, s) {
			continue
		}
		// #14419: same-name as-path container vs inline leaf/container —
		// inline regex wins, drop the whole group definition. Must not merge
		// children: a braced group body holds the regex as a bare child leaf
		// and merging it would re-introduce compiler last-wins.
		if asPathSameNameInlinePeer14419(ancestorPath, *dst, s) != nil {
			continue
		}
		// #14434: flat-set chained applications term (Keys [term <name>]
		// with body on a child leaf) is a container node, so the leaf
		// arm above never sees it. Merge same-name chained terms here;
		// adopt a distinct chained term beside its inline peer instead
		// of recursing (which would nest bodies). Braced terms have
		// multiple/named children and keep the container path below.
		if applicationTermFamilyNode14434(ancestorPath, s) && isApplicationTermChained14434(s) {
			if tpeer := findApplicationTermPeer14434(*dst, s); tpeer != nil {
				if mergeApplicationTermNodes14434(tpeer, s) {
					appendDuplicateBlockMergeMarkersToLeaves9023([]*Node{tpeer}, markers)
					continue
				}
			} else if !applicationTermExists14434(*dst, s) {
				*dst = append(*dst, s)
				continue
			} else {
				// Same name exists only as a braced/container peer:
				// keep adopt-beside twin → collision gate.
			}
		}
		// #14433 / #19331: expand statement-level `then` peers and packed
		// children on s before container merge so every action merges cleanly
		// under sameKeyedContainers9802 / receivingContainer9802.
		if peer := policyStatementThenPeer14433(ancestorPath, *dst, s); peer != nil && peer != s {
			expandPolicyStatementThenPeers19331(*dst)
			expanded := synthesizeExpandedPolicyStatementThen19331(s)
			if extra := countNodes(expanded.Children) - countNodes(s.Children); extra > 0 {
				if err := budget.charge(extra); err != nil {
					return err
				}
			}
			s = expanded
		}

		// Container node: find matching containers in dst.
		//
		// #9802: a level spread over two blocks is ONE level. Merging into the
		// first same-keyed container and stopping sent a group body to a
		// stanza that could not receive it, and left the stanza that could
		// without the group. The wildcard-keyed children go to every
		// same-keyed container, because each may hold different instances;
		// the rest go to the one that can receive them.
		// #15032: promote a brace-elided interface instance in dst to
		// its braced shape so an exact-name group container finds it
		// instead of twinning it (compiler last-wins then lost the
		// inline address).
		promoteInterfacePackedLeaves15032(ancestorPath, *dst, budget)
		if len(s.Keys) > 0 {
			promotePackedAPIAuthLeavesInDst(ancestorPath, *dst, s.Keys[0], budget)
		}
		found := false
		targets := sameKeyedContainers9802(*dst, s.Keys)
		if len(targets) == 0 {
			targets = canonicalWireguardPeerContainers(ancestorPath, *dst, s.Keys)
		}
		if len(targets) == 0 {
			targets = canonicalBGPNeighborContainers(ancestorPath, *dst, s.Keys)
		}
		if len(targets) > 0 {
			wild, rest := splitWildcardChildren9802(s.Children)
			// #9802 follow-up: route EACH concrete child to the stanza that can
			// receive it. Bundling them sent a body carrying `screen` and
			// `zones` to whichever stanza matched first, and the other stanza
			// never saw the group: measured, `trust.ScreenProfile` went from
			// `edge` to empty.
			for _, c := range rest {
				d := receivingContainer9802(targets, c)
				if err := mergeNodes(&d.Children, []*Node{c}, appendPath(ancestorPath, d.Keys), budget, group, vars, scope, haveExcept, deferWildcards); err != nil {
					return err
				}
			}
			for _, d := range targets {
				if len(wild) == 0 {
					break
				}
				// #6767: one clone per destination, charged before it is made,
				// exactly as the wildcard branch charges its fan-out.
				if err := budget.charge(countNodes(wild)); err != nil {
					return err
				}
				cloned := cloneNodes(wild)
				if err := mergeNodes(&d.Children, cloned, appendPath(ancestorPath, d.Keys), budget, group, vars, scope, haveExcept, deferWildcards); err != nil {
					return err
				}
			}
			found = true
		}
		if !found {
			// #14418 (DR15-H3): a group CONTAINER whose inline peer is a
			// PACKED leaf naming the same instance (`term t1 { ... }` beside
			// `term t1 from ... then reject;`). sameKeyedContainers9802 sees
			// containers only and the #4325 guard below needs one key, so
			// without this arm the container adopted beside the leaf and the
			// compiler composed/appended two same-name terms. Promote the
			// inline leaf and merge the container's children into it with
			// inline precedence instead of adopting.
			if peer := containerLeafPeer14418(ancestorPath, *dst, s); peer != nil {
				budget.notePromoted9855(peer)
				propagatePackedGroupAPIAuthScalar(budget, ancestorPath, peer)
				children := dropConflictingTerminalThen14418(peer, cloneNodes(s.Children))
				if err := budget.charge(countNodes(children)); err != nil {
					return err
				}
				if err := mergeNodes(&peer.Children, children, appendPath(ancestorPath, peer.Keys), budget, group, vars, scope, haveExcept, deferWildcards); err != nil {
					return err
				}
				continue
			}
			// #16546: a group CONTAINER whose inline peer is a BARE
			// presence leaf (`ssh;` beside `ssh { root-login deny; ... }`).
			// The bare leaf is the empty braced spelling, so promote it
			// and merge the container's children into it with inline
			// precedence instead of letting the #4325 guard below drop
			// the whole container.
			if peer := barePresenceContainerPeer16546(ancestorPath, *dst, s); peer != nil {
				budget.notePromoted9855(peer)
				children := cloneNodes(s.Children)
				if err := budget.charge(countNodes(children)); err != nil {
					return err
				}
				if err := mergeNodes(&peer.Children, children, appendPath(ancestorPath, peer.Keys), budget, group, vars, scope, haveExcept, deferWildcards); err != nil {
					return err
				}
				continue
			}
			// #19444: a group BGP neighbor container whose inline peer is a
			// bare or packed leaf naming the same canonical IPv6 peer.
			if peer := canonicalBGPNeighborLeafPeer(ancestorPath, *dst, s); peer != nil {
				budget.notePromoted9855(peer)
				children := cloneNodes(s.Children)
				if err := budget.charge(countNodes(children)); err != nil {
					return err
				}
				if err := mergeNodes(&peer.Children, children, appendPath(ancestorPath, peer.Keys), budget, group, vars, scope, haveExcept, deferWildcards); err != nil {
					return err
				}
				continue
			}
		}
		if !found {
			// Cross-shape guard (#4325): a single-key group container whose
			// leaf-list counterpart exists inline as a collapsed leaf sharing
			// Keys[0]. Leaf-list keys are handled by the union path above, so
			// this now only fires for a single-key container NOT modeled as a
			// leaf-list — keep the no-duplicate invariant (skip rather than
			// append a second node for the same key).
			// #12923: that guard also dropped a group's default-policy block
			// beside a flat stanza adopted from another group, resolving the
			// pair by order. Only an authored inline leaf keeps suppressing a
			// stanza; beside a group-adopted stanza the block materializes so
			// #11821/#12821 can see both values.
			if len(s.Keys) == 1 && hasMatchingLeaf(*dst, s.Keys) &&
				!barePresenceGuardExempts16546(ancestorPath, *dst, s) &&
				(!isDefaultPolicyGroupStanza12923(ancestorPath, s) ||
					!groupDefaultPolicyStanzaAdopted12923(budget, *dst)) &&
				!packedTailLeafExempts4325(ancestorPath, *dst, s) &&
				!isRoutingTermThenAction14425(ancestorPath, s) &&
				!isRoutingTermThenNextPolicy15259(ancestorPath, s) {
				// #15033: a deeper group's container replaces a shallower
				// adopted leaf peer (nested wins); inline keeps winning.
				if rpeer, rkey, ok := budget.shallowerAdoptedPeer15033(*dst, s, budget.applyOriginLevel15033); ok &&
					!leafListUnionEligible(ancestorPath, rkey, rpeer, s) &&
					!groupReplacePortUnionEligible(ancestorPath, rkey, rpeer, s) {
					hadChildren := len(s.Children) > 0
					if !deferWildcards {
						s.Children = pruneWildcardInstances9802(appendPath(ancestorPath, s.Keys), s.Children)
					}
					s.Children = pruneExcluded9862(s.Children, group, scope)
					if !deferWildcards && (wildcardInstanceNode9802(ancestorPath, s) ||
						(hadChildren && len(s.Children) == 0)) {
						continue
					}
					if err := budget.charge(countNodes([]*Node{s}) - 1); err != nil {
						return err
					}
					if isDefaultPolicyGroupBlock12823(ancestorPath, s) {
						if budget.groupDefaultPolicyBlocks12823 == nil {
							budget.groupDefaultPolicyBlocks12823 = make(map[*Node]bool)
						}
						budget.groupDefaultPolicyBlocks12823[s] = true
					}
					budget.replaceAdoptedPeer15033(dst, rpeer, s, budget.applyOriginLevel15033)
				}
				continue
			}
			hadChildren := len(s.Children) > 0
			wildLeft := len(s.Children)
			if !deferWildcards {
				// #9802: the adopted subtree is never recursed into, so a
				// wildcard-keyed INSTANCE inside it would land in the tree as
				// a literal name. It matched nothing by construction, so
				// prune it before charging/adopting.
				s.Children = pruneWildcardInstances9802(appendPath(ancestorPath, s.Keys), s.Children)
				wildLeft = len(s.Children)
			}
			// #9862: the adopted subtree is never recursed into either,
			// so excluded nested contributors must be pruned here even while
			// wildcard matching is deferred.
			s.Children = pruneExcluded9862(s.Children, group, scope)
			if !deferWildcards {
				if wildcardInstanceNode9802(ancestorPath, s) {
					continue
				}
				// A container whose whole body was wildcard-keyed adds
				// nothing; an independently-authored shell emptied by an
				// exclusion remains a real object.
				if hadChildren && len(s.Children) == 0 &&
					(wildLeft == 0 || contribExcluded9862(s, group, scope)) {
					continue
				}
			}
			// #6767: adopting a container WHOLESALE adds its entire subtree to
			// the AST without recursing into it, so the per-node charge above
			// never sees those nodes — a group carrying a million-node subtree
			// merged into a non-matching parent cost ONE unit. Charge the
			// subtree it actually adds. (The node itself was charged on entry,
			// hence -1.)
			if err := budget.charge(countNodes([]*Node{s}) - 1); err != nil {
				return err
			}
			if isDefaultPolicyGroupBlock12823(ancestorPath, s) {
				if budget.groupDefaultPolicyBlocks12823 == nil {
					budget.groupDefaultPolicyBlocks12823 = make(map[*Node]bool)
				}
				budget.groupDefaultPolicyBlocks12823[s] = true
			}
			// #15033: single-key containers adopted wholesale are terminal
			// for later precedence (their leaves live in Children and are
			// only reachable as this node); multi-key containers merge
			// recursively, so their leaves are tagged one level down.
			if len(s.Keys) == 1 {
				budget.tagNewSubtree15033(s, budget.applyOriginLevel15033)
			}
			markGroupAPIAuthScalarLeaves(budget, appendPath(ancestorPath, s.Keys), s.Children, budget.currentAPIAuthApplyID)
			*dst = append(*dst, s)
		}
	}
	return nil
}

// appendPath returns a fresh copy of base with keys appended, so recursive
// mergeNodes calls never alias or clobber a shared ancestorPath backing array.
func appendPath(base [][]string, keys []string) [][]string {
	out := make([][]string, len(base)+1)
	copy(out, base)
	out[len(base)] = keys
	return out
}

// schemaAtAncestorPath resolves the schema node addressed by an ancestor path,
// or nil when the path is not modelled. Extracted from isLeafListSchema so the
// #7648 packed-leaf expansion can reach the same context without duplicating
// the compoundKey descent.
func schemaAtAncestorPath(ancestorPath [][]string) *schemaNode {
	schema := setSchema
	for _, pk := range ancestorPath {
		if schema == nil || len(pk) == 0 {
			return nil
		}
		child := resolveSchemaChild(schema, pk[0])
		if child == nil {
			return nil
		}
		// consumeNodeKeys descends a compoundKey sub-token (family inet6) so
		// the leaf lookup lands at the correct level; args/midKeyword tokens
		// are identity values that do not change the schema level.
		_, child = consumeNodeKeys(pk, child)
		schema = child
	}
	return schema
}

// groupPackedLeafBody expands a group's COMPACT leaf into the children its
// BLOCK spelling would have produced, or nil when it carries no expandable
// tail (#7648).
//
// A group node carrying its body on `Keys` --
// `authentication-sha256 authentication-password "groupsecret"` -- is
// classified IsLeaf, so it took the leaf path and was OVERRIDDEN whenever a
// same-name node already existed inline. The BLOCK spelling of the same group
// is a container and merged correctly. Two spellings of one intent, opposite
// outcomes.
//
// Expanding lets the SAME override logic run one level down, which is what
// makes this correct rather than merely different:
//
//   - local `authentication-sha256 { }` (empty) -- no peer for the expanded
//     child, so the group's value is adopted. That is the case that was
//     silently dropped.
//   - local `authentication-sha256 { authentication-password "local"; }` --
//     the expanded child finds a peer and the ordinary apply-groups OVERRIDE
//     applies, so INLINE STILL WINS. The fix does not weaken that.
//
// Returns nil unless the tail actually expands under the schema. When it does
// not and the peer is a container, mergeNodes merges the tail from
// groupPackedLeafUnmodelledTail into it instead (#12530).
func groupPackedLeafBody(ancestorPath [][]string, s *Node) []*Node {
	if s == nil || len(s.Keys) < 2 {
		return nil
	}
	parent := schemaAtAncestorPath(ancestorPath)
	if parent == nil {
		return nil
	}
	leafSchema := resolveSchemaChild(parent, s.Keys[0])
	if leafSchema == nil || leafSchema.children == nil {
		// Not a container in the schema: a real scalar leaf, whose override
		// semantics are correct as they stand.
		return nil
	}
	expanded := packedBodyChildren(s, leafSchema)
	// packedBodyChildren returns s.Children unchanged when there is no tail to
	// expand; that is the not-applicable case.
	if len(expanded) == 0 || (len(expanded) == 1 && expanded[0] == s) {
		return nil
	}
	return expanded
}

// groupPackedLeafUnmodelledTail returns the tail of a packed group leaf that
// names a schema container, past its identity keys, as one leaf carrying the
// tail tokens' quote/bracket provenance (#12530). mergeNodes merges it into the
// inline container peer when groupPackedLeafBody cannot expand the tail, so the
// ordinary peer rules run one level down and post-expansion gates still see
// keywords outside the schema grammar.
func groupPackedLeafUnmodelledTail(ancestorPath [][]string, s *Node) []*Node {
	if s == nil || len(s.Keys) < 2 {
		return nil
	}
	parent := schemaAtAncestorPath(ancestorPath)
	if parent == nil {
		return nil
	}
	leafSchema := resolveSchemaChild(parent, s.Keys[0])
	if leafSchema == nil || leafSchema.children == nil {
		return nil
	}
	consumed, _ := consumeNodeKeys(s.Keys, leafSchema)
	if consumed <= 0 || consumed >= len(s.Keys) {
		return nil
	}
	tail := s.keySpan(consumed, len(s.Keys))
	return []*Node{tail}
}

// leafListPeer returns the first dst node that expresses the leaf-list keyed
// by key — either a COLLAPSED leaf ("name-server 9.9.9.9") or a single-key
// BLOCK container ("name-server { 9.9.9.9; }"). It mirrors hasMatchingLeaf's
// match rule so union and override agree on what counts as "the same key".
func leafListPeer(dst []*Node, key string) *Node {
	if key == "" {
		return nil
	}
	for _, n := range dst {
		if len(n.Keys) == 0 || n.Keys[0] != key {
			continue
		}
		if n.IsLeaf || len(n.Keys) == 1 {
			return n
		}
	}
	return nil
}

// leafListPeers16541 returns every dst node that expresses the leaf-list
// keyed by key, in destination order — the same match rule as leafListPeer.
// Repeated flat-set statements (`set ... export a` then `set ... export b`)
// stay SEPARATE sibling leaves, so a leaf-list at one level can be spread
// over several nodes; a union that only looks at the first of them splices
// the group's members between inline members (#16541).
func leafListPeers16541(dst []*Node, key string) []*Node {
	if key == "" {
		return nil
	}
	var out []*Node
	for _, n := range dst {
		if n == nil || len(n.Keys) == 0 || n.Keys[0] != key {
			continue
		}
		if n.IsLeaf || len(n.Keys) == 1 {
			out = append(out, n)
		}
	}
	return out
}

// lastLeafListPeer16541 returns the LAST dst node expressing the leaf-list
// keyed by key, or nil. It is the union TARGET: appending the group's
// members there keeps every inline member ahead of every group member
// (#16541), where appending to the first sibling produced [a c b] for
// inline `a`, `b` plus group `c`.
func lastLeafListPeer16541(dst []*Node, key string) *Node {
	peers := leafListPeers16541(dst, key)
	if len(peers) == 0 {
		return nil
	}
	return peers[len(peers)-1]
}

// mergeLeafListIntoSiblings16541 unions src's members into the leaf-list
// spread over peers (all same-key siblings at one level, in order), as
// mergeLeafListInto unions into a single node. Deduplication is computed
// over ALL siblings — a group member equal to a LATER inline member is
// already present, so it is not appended to an earlier sibling (the
// [a b b] duplicate) — and new members are appended to the LAST sibling,
// so the compiled order is every inline member in authored order followed
// by the new group members (#16541). When a duplicate spans siblings its
// #9862 ownership is recorded on the sibling that actually carries it,
// which mergeLeafListInto cannot know from the last sibling alone; the
// member-aligned view built here keeps that bookkeeping exact instead.
//
// The single-peer case is exactly mergeLeafListInto, which also carries
// the #9627 bare self-repeat onto the target; a multi-sibling union must
// not lose that repeat (the #9027 gate scans the merged tree), so
// self-repeats are carried onto the last sibling as well.
func mergeLeafListIntoSiblings16541(peers []*Node, src *Node) {
	if len(peers) == 0 || src == nil || len(src.Keys) == 0 {
		return
	}
	if len(peers) == 1 {
		mergeLeafListInto(peers[0], src)
		return
	}
	last := peers[len(peers)-1]
	self := src.Keys[0]
	var allMembers []leafListMemberGroups9862
	ownerOf := make(map[string]*Node)
	trackMembers := len(src.leafMemberGroups9862) > 0 || len(src.fromGroups) > 0
	for _, p := range peers {
		members := leafListMemberGroupsForNode9862(p)
		if len(p.leafMemberGroups9862) > 0 || len(p.fromGroups) > 0 {
			trackMembers = true
		}
		for _, m := range members {
			if _, ok := ownerOf[m.value]; !ok {
				ownerOf[m.value] = p
			}
			allMembers = append(allMembers, m)
		}
	}
	srcMembers := leafListMemberGroupsForNode9862(src)
	seen := make(map[string]bool)
	for _, m := range allMembers {
		if m.value != self || m.quoted {
			seen[m.value] = true
		}
	}
	perPeer := make(map[*Node][]leafListMemberGroups9862, len(peers))
	{
		idx := 0
		for _, p := range peers {
			n := len(leafListMemberGroupsForNode9862(p))
			if trackMembers {
				perPeer[p] = append([]leafListMemberGroups9862(nil), allMembers[idx:idx+n]...)
			}
			idx += n
		}
	}
	dstHadBracketed := hasBracketedKey(last)
	for _, m := range srcMembers {
		if m.value == self && !m.quoted {
			last.appendKey(m.value, m.quoted, m.bracketed)
			if m.bracketed {
				if src.BracketedClosed && !dstHadBracketed {
					last.BracketedClosed = true
				}
				dstHadBracketed = true
			}
			if trackMembers {
				perPeer[last] = append(perPeer[last], m)
			}
			continue
		}
		if seen[m.value] {
			if trackMembers {
				if owner := ownerOf[m.value]; owner != nil {
					members := perPeer[owner]
					for i := range members {
						if members[i].value == m.value {
							if len(members[i].groups) == 0 || len(m.groups) == 0 {
								members[i].groups = nil
							} else {
								unionMemberGroups9862(&members[i].groups, m.groups)
							}
							break
						}
					}
					perPeer[owner] = members
				}
			}
			if owner := ownerOf[m.value]; owner != nil {
				mergeLeafListDupOwnership9862(owner, src, m.value)
			}
			continue
		}
		seen[m.value] = true
		if last.IsLeaf {
			last.appendKey(m.value, m.quoted, m.bracketed)
			if m.bracketed {
				if src.BracketedClosed && !dstHadBracketed {
					last.BracketedClosed = true
				}
				dstHadBracketed = true
			}
		} else {
			child := &Node{
				Keys:          []string{m.value},
				IsLeaf:        true,
				InheritedFrom: src.InheritedFrom,
				fromGroups:    append([]string(nil), m.groups...),
			}
			child.setKeysQuoted([]bool{m.quoted})
			child.setKeysBracketed([]bool{m.bracketed}, src.BracketedClosed)
			last.Children = append(last.Children, child)
		}
		ownerOf[m.value] = last
		if trackMembers {
			perPeer[last] = append(perPeer[last], m)
		}
	}
	if trackMembers {
		for _, p := range peers {
			if p.fromGroups != nil {
				p.fromGroups = nil
			}
			p.leafMemberGroups9862 = perPeer[p]
		}
	}
}

// mergeLeafListInto unions the members of a group leaf-list node src into an
// existing inline leaf-list node dst. Members are read across both AST shapes
// (Keys[1:] AND child leaves), with their quote provenance. Inline members keep
// their position; group members not already present are appended in group
// order, deduplicated. The dst node's shape is preserved -- a collapsed leaf
// grows on Keys, a block container gains one child leaf per added member -- so
// the result is exactly ONE node for the key regardless of the two inputs'
// shapes. mergeLeafListIntoSiblings16541 is the sibling-wide form: it keeps
// this single-node behaviour for one peer and otherwise deduplicates over
// every same-key sibling, appending to the last (#16541).
//
// #9627: an UNQUOTED repeat of the leaf's own keyword in src is the ambiguous
// #9027 shape, and it is carried onto dst's Keys whatever dst's shape, never
// deduplicated. The #9027 gate runs on this merged tree and scans Keys, so it
// refuses the run (strict) or warns (lenient) exactly as it does for the same
// run authored inline, or inherited with no inline leaf. The union used to read
// src through firewallMatchValues, which DROPS that token, so a group's
// ambiguous run was silently resolved -- and hidden from the gate -- whenever an
// inline leaf of the same name existed. A QUOTED repeat is an ordinary member.
func mergeLeafListInto(dst, src *Node) {
	// Keep a parallel ownership record when either side carries #9862
	// provenance. Node-level fromGroups is still cleared for the historical
	// fallback, but filtering can now distinguish each union member.
	dstMembers := leafListMemberGroupsForNode9862(dst)
	srcMembers := leafListMemberGroupsForNode9862(src)
	trackMembers := len(dst.leafMemberGroups9862) > 0 ||
		len(src.leafMemberGroups9862) > 0 ||
		len(dst.fromGroups) > 0 || len(src.fromGroups) > 0
	if dst.fromGroups != nil {
		dst.fromGroups = nil
	}
	self := dst.Keys[0]
	seen := make(map[string]bool)
	for _, m := range dstMembers {
		if m.value != self || m.quoted {
			seen[m.value] = true
		}
	}
	dstHadBracketed := hasBracketedKey(dst)
	for _, m := range srcMembers {
		if m.value == self && !m.quoted {
			dst.appendKey(m.value, m.quoted, m.bracketed)
			if m.bracketed {
				if src.BracketedClosed && !dstHadBracketed {
					dst.BracketedClosed = true
				}
				dstHadBracketed = true
			}
			if trackMembers {
				dstMembers = append(dstMembers, m)
			}
			continue
		}
		if seen[m.value] {
			// #9862: a duplicate is owned by BOTH sides. Keep the member
			// when either contributor survives; never over-excluding it.
			if trackMembers {
				for i := range dstMembers {
					if dstMembers[i].value == m.value {
						if len(dstMembers[i].groups) == 0 || len(m.groups) == 0 {
							// Unknown/authored ownership is deliberately
							// conservative: one uncertain side means the
							// member must survive any group exclusion.
							dstMembers[i].groups = nil
						} else {
							unionMemberGroups9862(&dstMembers[i].groups, m.groups)
						}
						break
					}
				}
			}
			mergeLeafListDupOwnership9862(dst, src, m.value)
			continue
		}
		seen[m.value] = true
		if dst.IsLeaf {
			dst.appendKey(m.value, m.quoted, m.bracketed)
			if m.bracketed {
				if src.BracketedClosed && !dstHadBracketed {
					dst.BracketedClosed = true
				}
				dstHadBracketed = true
			}
		} else {
			child := &Node{
				Keys:          []string{m.value},
				IsLeaf:        true,
				InheritedFrom: src.InheritedFrom,
				fromGroups:    append([]string(nil), m.groups...),
			}
			child.setKeysQuoted([]bool{m.quoted})
			child.setKeysBracketed([]bool{m.bracketed}, src.BracketedClosed)
			dst.Children = append(dst.Children, child)
		}
		if trackMembers {
			dstMembers = append(dstMembers, m)
		}
	}
	if trackMembers {
		dst.leafMemberGroups9862 = dstMembers
	}
}

// leafListMember9627 is one member of a leaf-list node, with its quote and
// bracket provenance.
type leafListMember9627 struct {
	value     string
	quoted    bool
	bracketed bool
}

// leafListMembers9627 reads a leaf-list node's members across both AST shapes.
// Unlike firewallMatchValues it KEEPS a repeat of the leaf's own keyword: the
// union must not decide the #9027 ambiguity on the gate's behalf (#9627).
func leafListMembers9627(n *Node) []leafListMember9627 {
	var out []leafListMember9627
	for i := 1; i < len(n.Keys); i++ {
		if n.Keys[i] != "" {
			out = append(out, leafListMember9627{value: n.Keys[i], quoted: n.KeyQuoted(i), bracketed: n.KeyBracketed(i)})
		}
	}
	for _, vn := range n.Children {
		for i, k := range vn.Keys {
			if k != "" {
				out = append(out, leafListMember9627{value: k, quoted: vn.KeyQuoted(i), bracketed: vn.KeyBracketed(i)})
			}
		}
	}
	return out
}

// isLeafListSchema reports whether the leaf keyword key, resolved under the
// schema context ancestorPath, is a PURE single-token Junos leaf-list whose
// group + inline members UNION under apply-groups inheritance (#4070): a
// multi-value leaf that models no sub-structure, carries exactly one value
// token per member, and is not opted out. A scalar leaf, an args>=2 multi leaf
// (multi-token members), or a groupReplace leaf overrides instead. Returns
// false when the path or keyword is not modeled in setSchema, so an unmodeled
// leaf safely keeps the legacy override behavior.
//
// The gate is `multi:true && children==nil && args<=1 && !groupReplace`:
//   - multi + children==nil: the leaf-list discriminator (children==nil
//     excludes multi nodes carrying modifier sub-structure — CoS named
//     containers, static `next-hop [ a b ] { interface x; }`).
//   - args<=1: each member is a SINGLE token (application, source-address,
//     protocol, name-server, from community/as-path, export chains). An
//     args>=2 multi leaf packs multiple tokens per member (route-filter
//     `<prefix> <match-type>`, address-book `address <name> <prefix>`,
//     as-path `<name> <regex>`, CoS `queue <n> <class>`); token-level union
//     would mash the member tokens together, so it OVERRIDEs instead.
//   - !groupReplace: a token-packed args<=1 leaf that packs a SEPARATOR or
//     OPERATION keyword (port range `3000 to 4000`, `then community
//     add|set|delete|none`, `then as-path-prepend`) is explicitly opted out
//     (see the schemaNode.groupReplace doc) — union/dedup would corrupt it.
func isLeafListSchema(ancestorPath [][]string, key string) bool {
	schema := setSchema
	for _, pk := range ancestorPath {
		if schema == nil || len(pk) == 0 {
			return false
		}
		child := resolveSchemaChild(schema, pk[0])
		if child == nil {
			return false
		}
		// consumeNodeKeys descends a compoundKey sub-token (family inet6) so
		// the leaf lookup lands at the correct level; args/midKeyword tokens
		// are identity values that do not change the schema level.
		_, child = consumeNodeKeys(pk, child)
		schema = child
	}
	if schema == nil {
		return false
	}
	leaf := resolveSchemaChild(schema, key)
	return leaf != nil && leaf.multi && leaf.children == nil &&
		leaf.args <= 1 && !leaf.groupReplace
}

// leafListUnionEligible reports whether a group leaf-list node src should UNION
// into an existing inline node dst (both share Keys[0]==key at schema context
// ancestorPath), versus fall back to apply-groups OVERRIDE. Union requires the
// schema to classify key as a pure single-token value-list (isLeafListSchema)
// AND neither side to carry a range separator. A range like `3000 to 4000`
// packs the `to` separator onto the value list, so token-level union/dedup
// would corrupt it (a discard/reject port term would fail OPEN). The range
// check is a defensive net for any range-bearing leaf not explicitly marked
// groupReplace; the known port leaves already set the flag.
func leafListUnionEligible(ancestorPath [][]string, key string, dst, src *Node) bool {
	if !isLeafListSchema(ancestorPath, key) {
		return false
	}
	return !leafListCarriesRange(dst) && !leafListCarriesRange(src)
}

// isGroupReplacePortSchema reports whether key, resolved under
// ancestorPath, is one of the port leaves whose groupReplace flag exists
// only to protect RANGE spellings: the firewall `from` port leaves
// (destination-port, source-port, destination-port-except,
// source-port-except under family inet/inet6) and the NAT rule `match`
// destination-port (source and destination NAT). Scoped by schema
// identity — the resolved node is the actual setSchema node for the key
// under this ancestor path, and the key must be a port keyword — so the
// other groupReplace leaves (then community / as-path-prepend, NAT pool
// address packing `port <n>`, SNAT pool address packing `to`) never
// qualify even though they share the flag.
func isGroupReplacePortSchema(ancestorPath [][]string, key string) bool {
	switch key {
	case "destination-port", "source-port",
		"destination-port-except", "source-port-except":
	default:
		return false
	}
	parent := schemaAtAncestorPath(ancestorPath)
	if parent == nil {
		return false
	}
	leaf := resolveSchemaChild(parent, key)
	return leaf != nil && leaf.multi && leaf.children == nil &&
		leaf.args <= 1 && leaf.groupReplace
}

// groupReplacePortUnionEligible reports whether a groupReplace PORT leaf
// (#14423) should UNION into its inline peer instead of taking the
// groupReplace override. Union is exactly the range-free member set:
// neither side may carry a `to` range separator. When either side does,
// the pinned range override applies (inline wins) — token-merging a
// range into a member list would corrupt the matcher. Both compilers
// resolve every surviving token independently (the firewall via
// resolveFilterPortTokens over firewallMatchValues, NAT via
// parseDNATPortList) and append across nodes, so a range-free union is
// exactly the set of both sides' members.
func groupReplacePortUnionEligible(ancestorPath [][]string, key string, dst, src *Node) bool {
	if !isGroupReplacePortSchema(ancestorPath, key) {
		return false
	}
	// Reuse #14444's range predicate: it covers numeric and named-port
	// hyphen ranges (`1000-2000`, `http-https`) as well as `to`.
	return !groupReplaceBlockCarriesRange14444(dst) && !groupReplaceBlockCarriesRange14444(src)
}

// prefixListDefinitionInstanceDiffers14417 reports whether s is a packed
// policy-options prefix-list definition leaf (direct child of
// policy-options, Keys = [prefix-list NAME prefix...]) whose instance
// name differs from the inline peer. Such a leaf is a different named
// object sharing only Keys[0]; the legacy keyword-peer override dropped
// it (#14417). The from-level prefix-list reference (multi:true under a
// term from) is excluded: it is not a definition, and the policy-options
// ancestor check plus the children==nil schema test keep it on the
// existing leaf-list union path. Braced definitions (children-bearing)
// never reach this leaf arm as the group source.
func prefixListDefinitionInstanceDiffers14417(ancestorPath [][]string, peer, s *Node) bool {
	if peer == nil || s == nil || len(s.Keys) < 2 || len(peer.Keys) < 2 {
		return false
	}
	if s.Keys[0] != "prefix-list" || peer.Keys[0] != "prefix-list" {
		return false
	}
	if len(ancestorPath) == 0 {
		return false
	}
	last := ancestorPath[len(ancestorPath)-1]
	if len(last) == 0 || last[0] != "policy-options" {
		return false
	}
	parent := schemaAtAncestorPath(ancestorPath)
	if parent == nil {
		return false
	}
	leafSchema := resolveSchemaChild(parent, s.Keys[0])
	if leafSchema == nil || leafSchema.children != nil || leafSchema.multi {
		return false
	}
	return s.Keys[1] != peer.Keys[1]
}

// leafListCarriesRange reports whether a leaf-list node packs a Junos range
// separator ("to", as in `3000 to 4000`) onto its value list. Such a leaf
// carries a range, not a plain set — union/dedup would corrupt it.
//
// Deliberately does NOT match numeric hyphen tokens (`^\d+-\d+$`): this helper
// gates ALL ~130+ non-groupReplace leaf-lists, where user-defined names such
// as `address 10-20`, `application 8000-8080`, or `source-prefix-list 10-20`
// are valid single-token members that must still union under apply-groups.
// Numeric and named-port hyphen range detection is scoped strictly to
// groupReplace port leaves in groupReplaceBlockCarriesRange14444.
func leafListCarriesRange(n *Node) bool {
	if n == nil || len(n.Keys) == 0 {
		return false
	}
	for _, v := range firewallMatchValues(n) {
		if v == "to" {
			return true
		}
	}
	return false
}

// keysContainWildcard returns true if any key is the Junos wildcard "<*>".
func keysContainWildcard(keys []string) bool {
	for _, k := range keys {
		// #9423: ANY `<...>`-shaped key, not only the bare `<*>`. Recognising
		// only `<*>` sent `<ge-*>` down the ordinary container path, where a
		// key with no destination is ADOPTED — the compiled config gained an
		// interface literally named `<ge-*>`. Taking the wildcard branch is
		// what makes a non-matching pattern apply nothing instead.
		if _, ok := groupKeyPattern(k); ok {
			return true
		}
	}
	return false
}

// keysMatchWildcard checks if dst keys match src keys, where a `<...>` src key
// is a glob PATTERN matched against the dst key (#9423; `<*>` is the universal
// case of it). Both slices must have the same length.
func keysMatchWildcard(dst, src []string) bool {
	if len(dst) != len(src) {
		return false
	}
	for i := range src {
		if pat, ok := groupKeyPattern(src[i]); ok {
			if !globMatch(pat, dst[i]) {
				return false
			}
			continue
		}
		if src[i] != dst[i] {
			return false
		}
	}
	return true
}

// hasMatchingLeaf returns true if nodes contains a leaf whose first key
// matches. This prevents group values from overriding explicit config
// (e.g., if "host-name explicit" already exists, "host-name group" is skipped).
//
// It ALSO matches a single-key CONTAINER whose Keys[0] equals keys[0]
// (#4070). A leaf-list can be expressed either as a collapsed leaf
// ("name-server 1.1.1.1 2.2.2.2", Keys[0]=="name-server") or as a block
// container ("name-server { 1.1.1.1; 2.2.2.2; }", Keys==["name-server"]).
// Recognizing the block container here lets a collapsed group leaf and an
// existing block stanza (or vice versa) be treated as the SAME leaf-list
// instead of emitting both a leaf AND a container for one key. Only
// single-key containers cross-match: multi-key containers (e.g.
// ["family","inet"]) are real hierarchical nodes, never leaf-lists, and a
// leaf sharing only Keys[0] must not be confused with them.
func hasMatchingLeaf(nodes []*Node, keys []string) bool {
	if len(keys) == 0 {
		return false
	}
	for _, n := range nodes {
		if len(n.Keys) == 0 || n.Keys[0] != keys[0] {
			continue
		}
		if n.IsLeaf {
			return true
		}
		if len(n.Keys) == 1 {
			return true
		}
	}
	return false
}

// hasPackedTailMatchingLeaf returns true if nodes contains a leaf whose
// first key matches keys[0] and which carries a packed tail
// (len(Keys) > 1), e.g. `authentication md5 1;` or `from is-fragment;`.
// Such a leaf states only part of what a same-keyed container states,
// so it is not a duplicate of that container (#14414).
func hasPackedTailMatchingLeaf(nodes []*Node, keys []string) bool {
	if len(keys) == 0 {
		return false
	}
	for _, n := range nodes {
		if n.IsLeaf && len(n.Keys) > 1 && n.Keys[0] == keys[0] {
			return true
		}
	}
	return false
}

// packedTailLeafExempts4325 reports whether the #4325 guard must not
// drop the single-key group container s beside a packed-tail leaf in
// dst (#14414). A packed-tail leaf (len(Keys) > 1) states only part of
// what the container states — e.g. `authentication md5 1;` carries the
// OSPF auth TYPE while `authentication { md5 1 { key K; } }` carries
// the KEY — so "same key" does not mean "same content" and the
// container is adopted beside the leaf for the compiler to merge.
//
// Two shapes keep the guard:
//   - leaf-list keys (either spelling): the union path above owns
//     them, and a collapsed leaf there IS the same statement as the
//     block, so a second node would duplicate it;
//   - the #12923 default-policy choice beside a group-adopted stanza:
//     the pair must materialize for #11821/#12821, while beside an
//     authored inline choice the inline value wins alone.
func packedTailLeafExempts4325(ancestorPath [][]string, dst []*Node, s *Node) bool {
	if len(s.Keys) != 1 || isLeafListSchema(ancestorPath, s.Keys[0]) ||
		isDefaultPolicyGroupStanza12923(ancestorPath, s) {
		return false
	}
	return hasPackedTailMatchingLeaf(dst, s.Keys)
}
