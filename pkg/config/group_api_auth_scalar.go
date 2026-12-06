package config

import "strings"

// group_api_auth_scalar.go carries the #19257 group-expansion support for
// the #14448 `system services web-management api-auth` duplicate
// `class`/`expires` gate.
//
// During ExpandGroups, scalar leaves inside an applied group body merge
// sequentially into an existing inline container (`api-auth`, `user <name>`,
// or `key <name>`): without same-application provenance tracking, the first
// duplicate leaf is adopted and the second sees the first as a peer and is
// silently dropped — inverting Junos last-wins into first-wins and hiding the
// conflict from validateAPIAuthDuplicateScalarAST.
//
// Each group application gets a fresh applyID on groupExpandBudget, and each
// wildcard pattern within a group body gets a deterministic wildcard scope
// keyed by (applyID, owning group wildcard ID, pattern). Leaves from the SAME
// application/wildcard scope adopt beside their peer so both survive for
// strict rejection and lenient last-wins; inline peers (applyID 0), distinct
// applied groups, concrete-vs-wildcard defaults, and nested-group wildcards
// keep standard Junos override precedence.

var apiAuthContainerChain = [...]string{"system", "services", "web-management", "api-auth"}

type apiAuthWildcardScopeKey struct {
	applyID   uint64
	wildOwner uint64
	pattern   string
}

func (b *groupExpandBudget) beginAPIAuthApplyScope() uint64 {
	if b == nil {
		return 0
	}
	prev := b.currentAPIAuthApplyID
	b.nextAPIAuthApplyID++
	b.currentAPIAuthApplyID = b.nextAPIAuthApplyID
	return prev
}

// beginAPIAuthWildcardScope returns the previous currentAPIAuthApplyID and
// activates the deterministic scope ID for a wildcard container matching under
// the current group application. Sibling wildcards with the same pattern and
// owning group body share one scope ID (so same-group wildcard duplicates
// adopt beside each other), while concrete siblings, distinct patterns, and
// wildcards inherited from nested groups receive distinct IDs.
func (b *groupExpandBudget) beginAPIAuthWildcardScope(s *Node) uint64 {
	if b == nil || s == nil {
		return 0
	}
	prev := b.currentAPIAuthApplyID
	key := apiAuthWildcardScopeKey{
		applyID:   b.currentAPIAuthApplyID,
		wildOwner: s.apiAuthWildcardScope,
		pattern:   strings.Join(s.Keys, "\x00"),
	}
	if b.apiAuthWildcardScopeMap == nil {
		b.apiAuthWildcardScopeMap = make(map[apiAuthWildcardScopeKey]uint64)
	}
	id, ok := b.apiAuthWildcardScopeMap[key]
	if !ok {
		b.nextAPIAuthApplyID++
		id = b.nextAPIAuthApplyID
		b.apiAuthWildcardScopeMap[key] = id
	}
	b.currentAPIAuthApplyID = id
	return prev
}

// stampGroupAPIAuthWildcardOwner allocates one ownership ID for a group's own
// body before nested apply-groups expand into it, stamping every wildcard node
// directly authored in that body so deferred nested-group wildcards keep their
// own owner IDs across memoization and cloning.
func stampGroupAPIAuthWildcardOwner(budget *groupExpandBudget, nodes []*Node) {
	if budget == nil || len(nodes) == 0 || !nodesHaveWildcard(nodes) {
		return
	}
	budget.nextAPIAuthWildcardOwner++
	stampAPIAuthWildcardScopeNodes(nodes, budget.nextAPIAuthWildcardOwner)
}

func nodesHaveWildcard(nodes []*Node) bool {
	for _, n := range nodes {
		if n == nil {
			continue
		}
		if keysContainWildcard(n.Keys) || nodesHaveWildcard(n.Children) {
			return true
		}
	}
	return false
}

func stampAPIAuthWildcardScopeNodes(nodes []*Node, owner uint64) {
	if owner == 0 {
		return
	}
	for _, n := range nodes {
		if n == nil {
			continue
		}
		if keysContainWildcard(n.Keys) {
			n.apiAuthWildcardScope = owner
		}
		if len(n.Children) > 0 {
			stampAPIAuthWildcardScopeNodes(n.Children, owner)
		}
	}
}

func apiAuthKeysStartWith(keys []string, names ...string) bool {
	if len(keys) < len(names) {
		return false
	}
	for i, want := range names {
		if keys[i] != want {
			return false
		}
	}
	return true
}

// flattenAPIAuthAncestor concatenates ancestorPath tokens into buf so
// header-packed container ancestors (`system services { ... }`,
// `services web-management { ... }`, `web-management api-auth { ... }`) are
// recognized identically to single-keyword nested stanzas.
func flattenAPIAuthAncestor(ancestorPath [][]string, buf *[8]string) ([]string, bool) {
	n := 0
	for _, pk := range ancestorPath {
		if len(pk) == 0 {
			return nil, false
		}
		if n+len(pk) > len(buf) {
			return nil, false
		}
		for _, tok := range pk {
			buf[n] = tok
			n++
		}
	}
	return buf[:n], true
}

func apiAuthSchemaAtDepth(flatLen int) *schemaNode {
	switch flatLen {
	case 0:
		return systemSchema9792()
	case 1:
		return refSystemServices.resolve()
	case 2:
		if svc := refSystemServices.resolve(); svc != nil {
			return svc.children["web-management"]
		}
		return nil
	case 3:
		return refWebMgmtAPIAuth.resolve()
	default:
		return nil
	}
}

// isAPIAuthScalarAncestor reports whether ancestorPath addresses an
// api-auth scalar scope: default (`system/services/web-management/api-auth`),
// flat per-credential (`.../api-auth/user <name>` or `.../api-auth/key <name>`),
// or nested per-credential (`.../api-auth/user/<name>` or `.../api-auth/key/<name>`),
// including header-packed ancestor containers.
func isAPIAuthScalarAncestor(ancestorPath [][]string) bool {
	var buf [8]string
	flat, ok := flattenAPIAuthAncestor(ancestorPath, &buf)
	if !ok || len(flat) < 4 || !apiAuthKeysStartWith(flat, apiAuthContainerChain[:]...) {
		return false
	}
	switch len(flat) {
	case 4:
		return true
	case 6:
		return (flat[4] == "user" || flat[4] == "key") && flat[5] != ""
	default:
		return false
	}
}

// isAPIAuthScalarLeaf reports whether n is a direct `class` or `expires`
// leaf at a `system services web-management api-auth` scope (default,
// per-user, or per-key).
func isAPIAuthScalarLeaf(ancestorPath [][]string, n *Node) bool {
	if n == nil || !n.IsLeaf || len(n.Keys) == 0 {
		return false
	}
	if n.Keys[0] != "class" && n.Keys[0] != "expires" {
		return false
	}
	return isAPIAuthScalarAncestor(ancestorPath)
}

// isAPIAuthZeroArgPackedContainerLeaf reports whether n is a packed leaf at a
// zero-arg container level along the `system services web-management api-auth`
// chain (`system services web-management api-auth ...`, `services
// web-management api-auth ...`, `web-management api-auth ...`, or
// `api-auth ...`), including under header-packed ancestor containers.
func isAPIAuthZeroArgPackedContainerLeaf(ancestorPath [][]string, n *Node) bool {
	if n == nil || !n.IsLeaf || len(n.Keys) < 2 {
		return false
	}
	var buf [8]string
	flat, ok := flattenAPIAuthAncestor(ancestorPath, &buf)
	if !ok || len(flat) > 3 {
		return false
	}
	for i, tok := range flat {
		if tok != apiAuthContainerChain[i] {
			return false
		}
	}
	rem := apiAuthContainerChain[len(flat):]
	return len(n.Keys) > len(rem) && apiAuthKeysStartWith(n.Keys, rem...)
}

// isAPIAuthNamedPackedLeaf reports whether n is a packed `user` or `key` leaf
// under `system services web-management api-auth` (`user <name> ...` or
// `<name> ...` inside `user { ... }`).
func isAPIAuthNamedPackedLeaf(ancestorPath [][]string, n *Node) bool {
	if n == nil || !n.IsLeaf || len(n.Keys) < 2 {
		return false
	}
	var buf [8]string
	flat, ok := flattenAPIAuthAncestor(ancestorPath, &buf)
	if !ok || len(flat) < 4 || !apiAuthKeysStartWith(flat, apiAuthContainerChain[:]...) {
		return false
	}
	switch len(flat) {
	case 4:
		return len(n.Keys) >= 3 && (n.Keys[0] == "user" || n.Keys[0] == "key")
	case 5:
		return (flat[4] == "user" || flat[4] == "key") && len(n.Keys) >= 2
	default:
		return false
	}
}

// synthesizePackedAPIAuthContainer unpacks a zero-arg packed api-auth
// container leaf (`system`/`services`/`web-management`/`api-auth ...;`) into
// its braced container shape when its tail expands cleanly under the schema.
// Declined/unmodelled tails return nil so downstream #14412/#18771 gates see
// the raw leaf untouched.
func synthesizePackedAPIAuthContainer(ancestorPath [][]string, s *Node) *Node {
	if !isAPIAuthZeroArgPackedContainerLeaf(ancestorPath, s) {
		return nil
	}
	var buf [8]string
	flat, ok := flattenAPIAuthAncestor(ancestorPath, &buf)
	if !ok {
		return nil
	}
	leafSchema := apiAuthSchemaAtDepth(len(flat))
	if leafSchema == nil {
		return nil
	}
	body, decline := packedBodyChildrenWithDecline(s, leafSchema)
	if decline.declined || len(body) == 0 || sameNodes9855(body, s.Children) {
		return nil
	}
	markSynthTerminals9855(body)
	if s.apiAuthWildcardScope != 0 {
		stampAPIAuthWildcardScopeNodes(body, s.apiAuthWildcardScope)
	}
	synth := &Node{
		Keys:                []string{s.Keys[0]},
		Children:            body,
		IsLeaf:              false,
		InheritedFrom:       s.InheritedFrom,
		packedTailSite18771: s.packedTailSite18771,
	}
	if len(s.KeysQuoted) > 0 {
		synth.setKeysQuoted([]bool{s.KeysQuoted[0]})
	}
	if len(s.KeysBracketed) > 0 {
		synth.setKeysBracketed([]bool{s.KeysBracketed[0]}, s.BracketedClosed)
	}
	return synth
}

// promotePackedAPIAuthLeavesInDst promotes any zero-arg packed api-auth
// container leaf in dst matching targetKey into its braced container shape
// before container matching, preserving both #19257 applyID and #15033 origin
// level on the promoted children.
func promotePackedAPIAuthLeavesInDst(ancestorPath [][]string, dst []*Node, targetKey string, budget *groupExpandBudget) {
	if targetKey == "" {
		return
	}
	for _, d := range dst {
		if d == nil || !d.IsLeaf || len(d.Keys) < 2 || d.Keys[0] != targetKey {
			continue
		}
		synth := synthesizePackedAPIAuthContainer(ancestorPath, d)
		if synth == nil {
			continue
		}
		oldKeys := d.Keys
		d.replaceKeys(oldKeys[:1],
			maskSlice(keyMask(d.KeysQuoted, len(oldKeys)), 0, 1),
			maskSlice(keyMask(d.KeysBracketed, len(oldKeys)), 0, 1),
			d.BracketedClosed)
		d.Children = synth.Children
		d.IsLeaf = false
		propagatePackedGroupAPIAuthScalar(budget, ancestorPath, d)
	}
}

// markGroupAPIAuthScalarNode records budget.currentAPIAuthApplyID on a
// single adopted api-auth scalar or packed named api-auth leaf.
func markGroupAPIAuthScalarNode(budget *groupExpandBudget, ancestorPath [][]string, n *Node) {
	if budget == nil || budget.currentAPIAuthApplyID == 0 || n == nil {
		return
	}
	if !isAPIAuthScalarLeaf(ancestorPath, n) && !isAPIAuthNamedPackedLeaf(ancestorPath, n) {
		return
	}
	if budget.groupAPIAuthScalarApplyID == nil {
		budget.groupAPIAuthScalarApplyID = make(map[*Node]uint64)
	}
	budget.groupAPIAuthScalarApplyID[n] = budget.currentAPIAuthApplyID
}

// markGroupAPIAuthScalarLeaves records applyID for every api-auth
// class/expires leaf (and packed named api-auth leaf carrying them) inside a
// group subtree rooted at ancestorPath.
func markGroupAPIAuthScalarLeaves(budget *groupExpandBudget, ancestorPath [][]string, nodes []*Node, applyID uint64) {
	if budget == nil || applyID == 0 {
		return
	}
	for _, n := range nodes {
		if n == nil {
			continue
		}
		if isAPIAuthScalarLeaf(ancestorPath, n) || isAPIAuthNamedPackedLeaf(ancestorPath, n) {
			if budget.groupAPIAuthScalarApplyID == nil {
				budget.groupAPIAuthScalarApplyID = make(map[*Node]uint64)
			}
			budget.groupAPIAuthScalarApplyID[n] = applyID
		}
		if !n.IsLeaf && len(n.Children) > 0 {
			markGroupAPIAuthScalarLeaves(budget, appendPath(ancestorPath, n.Keys), n.Children, applyID)
		}
	}
}

// shouldAdoptAPIAuthScalarBeside reports whether s should adopt beside peer
// because both are api-auth class/expires scalar leaves from the SAME
// apply-group application/wildcard scope (preserving group-internal duplicates
// for #14448 validation and lenient last-wins).
func shouldAdoptAPIAuthScalarBeside(budget *groupExpandBudget, ancestorPath [][]string, peer, s *Node) bool {
	if budget == nil || peer == nil || s == nil || budget.currentAPIAuthApplyID == 0 {
		return false
	}
	if budget.groupAPIAuthScalarApplyID[peer] != budget.currentAPIAuthApplyID {
		return false
	}
	return isAPIAuthScalarLeaf(ancestorPath, s)
}

// propagatePackedGroupAPIAuthScalar copies peer's apply-group provenance and
// #15033 origin level onto the children synthesized when a group-adopted
// packed leaf is promoted into a container.
func propagatePackedGroupAPIAuthScalar(budget *groupExpandBudget, ancestorPath [][]string, peer *Node) {
	if budget == nil || peer == nil {
		return
	}
	if lvl, ok := budget.applyLevelByNode15033[peer]; ok {
		budget.tagNewSubtree15033(peer, lvl)
	}
	peerApplyID := budget.groupAPIAuthScalarApplyID[peer]
	if peerApplyID == 0 {
		return
	}
	delete(budget.groupAPIAuthScalarApplyID, peer)
	markGroupAPIAuthScalarLeaves(budget, appendPath(ancestorPath, peer.Keys), peer.Children, peerApplyID)
}

// pruneShallowerAPIAuthScalarSiblings removes any additional shallower
// group-adopted api-auth class/expires siblings that stayed in *dst after
// replaceAdoptedPeer15033 replaced the first shallower peer with a deeper
// apply-groups scalar leaf (#15033/#19257).
func pruneShallowerAPIAuthScalarSiblings(budget *groupExpandBudget, ancestorPath [][]string, dst *[]*Node, replacement *Node, key string) {
	if budget == nil || dst == nil || replacement == nil || key == "" {
		return
	}
	if !isAPIAuthScalarLeaf(ancestorPath, replacement) {
		return
	}
	out := (*dst)[:0]
	for _, d := range *dst {
		if d != replacement && d != nil && d.IsLeaf && d.Name() == key {
			if lvl, ok := budget.applyLevelByNode15033[d]; ok && lvl < budget.applyOriginLevel15033 {
				delete(budget.applyLevelByNode15033, d)
				delete(budget.groupAPIAuthScalarApplyID, d)
				continue
			}
		}
		out = append(out, d)
	}
	*dst = out
}
