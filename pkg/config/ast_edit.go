package config

import (
	"errors"
	"fmt"
	"strings"
)

// ErrPathNotFound is the sentinel every DeletePath "target does not exist"
// error wraps (#4423 M9). Callers that TOLERATE a missing delete — notably the
// event-options change-configuration batch, whose Junos semantics treat a
// delete of an absent path as a no-op rather than a failure — must test it with
// errors.Is(err, config.ErrPathNotFound) rather than substring-matching the
// message text, so a future reword of the human-readable detail cannot silently
// turn a tolerated missing-delete into a batch-aborting hard reject. The
// wrapped messages keep their original "path not found: ..." prefix, so any
// remaining string matchers continue to work during the transition.
var ErrPathNotFound = errors.New("path not found")

// ErrAmbiguousPath is returned when a destination parent prefix matches
// multiple siblings without an exact identity match (#20650).
var ErrAmbiguousPath = errors.New("ambiguous path")

// rekeyBracketProvenance carries a copied/renamed node's bracket mask across
// its new identity (parent-review MEDIUM on #9881). Bracket provenance has
// two roles and they re-key differently:
//   - STRUCTURAL (containers): where the key group ends. FormatSet re-emits
//     the brackets from it and replay rebuilds wide from that; the clone
//     shares the source's shape and key count, so the mask stays valid and
//     MUST stay — clearing it renders the copy bare and replay splits a
//     surplus member into the body (the #6668 defect).
//   - AUTHORSHIP (leaves): which value tokens were bracket-written, read by
//     the #9881 as-path gate. The destination keys were never
//     bracket-authored, so a stale true would refuse a key that was never
//     bracketed — clear it. (Leaves never render brackets either way:
//     nodeKeyBracketMask nils them and the multi absorber re-collapses.)
//
// A rename that changes nothing (same keys) keeps the mask even on a leaf:
// clearing there would let `rename X to X` launder a flagged definition
// past the strict gate.
func rekeyBracketProvenance(n *Node, changed bool) {
	if n == nil || !n.IsLeaf || !changed {
		return
	}
	n.setKeysBracketed(nil, false)
}

// BareDestinationParent returns the destination parent path for a
// copy/rename: dst[:len(dst)-nk], except that a bare destination
// (empty parent) inherits the source parent path.
func BareDestinationParent(src, dst []string, nk int) []string {
	dstParentPath := dst[:len(dst)-nk]
	if len(dstParentPath) != 0 || len(src) <= nk {
		return dstParentPath
	}
	return append([]string(nil), src[:len(src)-nk]...)
}

// SourceIdentityLen returns the token count of the source node's
// identity (len of its Keys) for a copy/rename source path.
func (t *ConfigTree) SourceIdentityLen(src []string) (int, bool) {
	srcNode, _, err := t.findNodeWithParent(src)
	if err != nil {
		return 0, false
	}
	return len(srcNode.Keys), true
}

// CopyRenameDstIdentityLen reports whether dst is a BARE destination
// for src: len(dst) equals the source identity's token count, as
// segmented by the schema. ok=false when src cannot be segmented.
func CopyRenameDstIdentityLen(src, dst []string) (nk int, bare bool, ok bool) {
	starts := editIdentityStarts(src)
	if len(starts) == 0 {
		return 0, false, false
	}
	nk = len(src) - starts[len(starts)-1]
	if nk <= 0 {
		return 0, false, false
	}
	return nk, len(dst) == nk, true
}

// ResolveBareCopyRenameDestination returns the full destination path a
// copy/rename will act on (#15757): a bare destination (identity-only,
// e.g. `user root` for source `system login user operator`) is resolved
// under the SOURCE parent via BareDestinationParent — exactly as
// CopyPath/RenamePath place it — while any non-bare destination is
// returned unchanged. src must already be fully resolved (edit cursor
// applied). When the source cannot be schema-segmented the destination
// is returned unchanged: the executor then fails on its own arity /
// lookup checks, and callers that adjudicate must not invent a parent.
func ResolveBareCopyRenameDestination(src, dst []string) []string {
	nk, bare, ok := CopyRenameDstIdentityLen(src, dst)
	if !ok || !bare {
		return dst
	}
	parent := BareDestinationParent(src, dst, nk)
	if len(parent) == 0 {
		return dst
	}
	out := make([]string, 0, len(parent)+len(dst))
	out = append(out, parent...)
	out = append(out, dst...)
	return out
}

// ResolvedRenameDestination is ResolveBareCopyRenameDestination
// segmenting the source against the candidate tree's actual node
// identity, for callers that hold the tree (#15757 lineage): the
// schema walk can mis-segment a source the tree resolves differently,
// so the tree's Keys length wins when the source node exists. Falls
// back to the schema-only resolution when the source is absent (the
// rename itself will then fail and record no lineage).
func (t *ConfigTree) ResolvedRenameDestination(src, dst []string) []string {
	if t == nil {
		return ResolveBareCopyRenameDestination(src, dst)
	}
	nk, found := t.SourceIdentityLen(src)
	if !found || nk <= 0 || len(dst) != nk {
		return ResolveBareCopyRenameDestination(src, dst)
	}
	parent := BareDestinationParent(src, dst, nk)
	if len(parent) == 0 {
		return dst
	}
	out := make([]string, 0, len(parent)+len(dst))
	out = append(out, parent...)
	out = append(out, dst...)
	return out
}

// ResolveCopyRenameDestination returns the full destination path a
// copy/rename will act on (#16825): it applies the edit cursor exactly
// as the executors do (PrependEditPathForCopyDst — a bare destination
// stays under the SOURCE parent, any other destination is
// cursor-prepended), then resolves a bare destination under the
// source parent (ResolveBareCopyRenameDestination, #15757). src and
// dst are the typed endpoints; src must be relative to editPath (the
// full source is derived inside). This is the one helper the
// authorization gate and every cursor-prepending executor share, so
// the destination adjudicated is the destination acted on and the
// two cannot diverge (#9938 / #14147 / #15757 / #16825 family).
func ResolveCopyRenameDestination(editPath, src, dst []string) []string {
	fullSrc := make([]string, 0, len(editPath)+len(src))
	fullSrc = append(fullSrc, editPath...)
	fullSrc = append(fullSrc, src...)
	expanded := PrependEditPathForCopyDst(editPath, fullSrc, dst)
	return ResolveBareCopyRenameDestination(fullSrc, expanded)
}

// PrependEditPathForCopyDst prepends the edit cursor to a copy/rename
// destination UNLESS it is bare (#15237 A53-04): a bare destination
// is a new identity under the SOURCE parent, so prepending the
// cursor would misplace it; the daemon resolves it via
// BareDestinationParent. src here is the already cursor-prefixed source.
func PrependEditPathForCopyDst(editPath, src, dst []string) []string {
	if _, bare, ok := CopyRenameDstIdentityLen(src, dst); ok && bare {
		return dst
	}
	if len(editPath) == 0 {
		return dst
	}
	return append(append([]string{}, editPath...), dst...)
}

// CopyPath copies a subtree from src to dst, replacing the source node's keys
// with the destination's last N keys (N = len(sourceNode.Keys)).
//
// Both the source node and the destination PARENT are resolved by FULL identity
// via the longest-consumed-match navigator (findNodeWithParent / childrenAtPath) —
// the SAME resolver RenamePath uses — NOT the first-keyword-match insertNode the
// pre-#5822 implementation used. insertNode stopped at the FIRST child whose
// first keyword matched (historical pre-#15195 matchNodeKeys returned a 1-key
// partial match when the keyword matched but later keys differed), so a copy
// whose destination parent was
// a NON-FIRST same-keyword sibling — e.g. `copy ... to policy Z` with siblings
// [policy A, policy B, policy Z] — descended into `policy A` and inserted the
// clone under the WRONG subtree (insertion-order dependent). This is the copy-side
// sibling of the #3982 rename-side fix; keeping two navigators with different
// ambiguity semantics WAS the bug, so insertNode is removed and both edit paths
// now share one resolver.
//
// Collision + atomicity: a copy whose new identity already exists under the
// destination parent is REJECTED (not silently merged or duplicated), mirroring
// RenamePath's collision guard. The destination parent is resolved and the
// collision checked BEFORE any mutation, and the source is cloned only after both
// pass, so a failed copy (missing destination parent OR collision) leaves the
// tree byte-for-byte unchanged. A missing destination parent wraps ErrPathNotFound
// so callers can classify it with errors.Is.
// #15237 A53-04: a bare destination (`len(dst)==nk`, e.g. the Junos
// form `rename … policy deny-ssh to policy deny-ssh-v2` typed from
// the zone-pair cursor, or `copy interfaces ge-0/0/0 to ge-0/0/2`)
// names a NEW IDENTITY UNDER THE SOURCE PARENT, not a node at the
// tree root. Previously dstParentPath was empty in that case, so the
// clone/renamed node landed at the root as a junk top-level stanza
// (`policy deny-ssh-v2`, `ge-0/0/2`) that commit check refused — and
// an operator "fixing" the error by deleting the junk deleted the
// moved policy. BareDestinationParent resolves that case; any other
// destination keeps its explicit parent, and the existing
// longest-match parent resolution + collision guard still apply.
func (t *ConfigTree) CopyPath(src, dst []string) error {
	if len(src) == 0 || len(dst) == 0 {
		return fmt.Errorf("empty path")
	}
	srcNode, _, err := t.findNodeWithParent(src)
	if err != nil {
		return fmt.Errorf("%w: source %s", ErrPathNotFound, strings.Join(src, " "))
	}
	nk := len(srcNode.Keys)
	if len(dst) < nk {
		return fmt.Errorf("destination path too short")
	}
	newKeys := append([]string(nil), dst[len(dst)-nk:]...)
	dstParentPath := BareDestinationParent(src, dst, nk)

	// Resolve the destination parent via the longest-consumed-match navigator so a
	// non-first same-keyword sibling parent is reached by full identity (#5822).
	dstParent, err := t.childrenAtPath(dstParentPath)
	if err != nil {
		if errors.Is(err, ErrAmbiguousPath) {
			return fmt.Errorf("destination parent %s: %w", strings.Join(dstParentPath, " "), err)
		}
		return fmt.Errorf("%w: destination parent %s", ErrPathNotFound, strings.Join(dstParentPath, " "))
	}
	// Reject copying a node into itself or any descendant (#20599).
	if nodeSubtreeContainsChildrenSlice(srcNode, dstParent) {
		return fmt.Errorf("cannot copy %s into its own subtree: %s", strings.Join(src, " "), strings.Join(dst, " "))
	}
	// Collision guard: reject a copy onto an existing same-identity target rather
	// than silently duplicating it. Checked BEFORE any mutation.
	for _, n := range *dstParent {
		if keysEqual(n.Keys, newKeys) {
			return fmt.Errorf("copy target already exists: %s", strings.Join(dst, " "))
		}
	}
	// All checks passed — now (and only now) mutate: clone the source subtree,
	// stamp the destination keys, and append under the resolved parent.
	cloned := cloneNodes([]*Node{srcNode})[0]
	cloned.replaceKeys(newKeys, nil, keyMask(cloned.KeysBracketed, len(cloned.Keys)), cloned.BracketedClosed)
	// Brackets re-key by role: containers keep the structural grouping the
	// clone shares, leaves drop authorship they were never written with.
	rekeyBracketProvenance(cloned, true)
	*dstParent = append(*dstParent, cloned)
	return nil
}

// RenamePath moves a subtree from src to dst path.
//
// The source node is resolved by its FULL identity (the named key, e.g.
// `policy <name>` / `term <name>`) via findNodeWithParent, which prefers the
// longest key match over the first keyword match. This is what lets a
// NON-FIRST same-keyword sibling be renamed: the earlier removeNode-based
// implementation broke on the first child whose FIRST key matched, so
// `rename policy B to B2` with siblings [A B C] resolved `policy A`, descended
// into it, and failed "source not found" (the #3982 read-all-siblings defect,
// the config-edit sibling of #3842/#2419/#3975/#3980).
//
// A rename that only changes the name (the common case: destination parent ==
// source parent) is performed IN PLACE so sibling order is preserved. A rename
// that moves the node under a different parent removes it from the source and
// appends it to the destination. Either way the renamed node keeps its
// children / sub-config. A rename whose new identity collides with an existing
// sibling under the destination parent is rejected rather than creating a
// duplicate.
func (t *ConfigTree) RenamePath(src, dst []string) error {
	if len(src) == 0 || len(dst) == 0 {
		return fmt.Errorf("empty path")
	}
	srcNode, srcParent, err := t.findNodeWithParent(src)
	if err != nil {
		return fmt.Errorf("source not found: %s", strings.Join(src, " "))
	}
	nk := len(srcNode.Keys)
	if len(dst) < nk {
		return fmt.Errorf("destination path too short")
	}
	newKeys := append([]string(nil), dst[len(dst)-nk:]...)
	dstParentPath := BareDestinationParent(src, dst, nk)
	dstParent, err := t.childrenAtPath(dstParentPath)
	if err != nil {
		if errors.Is(err, ErrAmbiguousPath) {
			return fmt.Errorf("destination parent %s: %w", strings.Join(dstParentPath, " "), err)
		}
		return fmt.Errorf("destination parent not found: %s", strings.Join(dstParentPath, " "))
	}
	// Reject renaming a node into itself or any descendant (#20599); unlinking
	// srcNode from its real parent and appending under its own subtree would
	// silently detach the entire subtree from the root.
	if nodeSubtreeContainsChildrenSlice(srcNode, dstParent) {
		return fmt.Errorf("cannot rename %s into its own subtree: %s", strings.Join(src, " "), strings.Join(dst, " "))
	}
	// Collision guard: reject a rename whose new identity duplicates an
	// existing sibling under the destination parent (excluding the node being
	// renamed, so renaming to the same name is a no-op rather than an error).
	for _, n := range *dstParent {
		if n != srcNode && keysEqual(n.Keys, newKeys) {
			return fmt.Errorf("rename target already exists: %s", strings.Join(dst, " "))
		}
	}
	if dstParent == srcParent {
		// Same parent: rename in place, preserving sibling order and children.
		// Compare BEFORE stamping: a same-name rename is a no-op and keeps
		// the mask rather than laundering it.
		changed := !keysEqual(srcNode.Keys, newKeys)
		srcNode.replaceKeys(newKeys, nil,
			keyMask(srcNode.KeysBracketed, len(srcNode.Keys)), srcNode.BracketedClosed)
		rekeyBracketProvenance(srcNode, changed)
		return nil
	}
	// Different parent: detach from the source parent and append to the
	// destination parent, keeping the node's children/sub-config.
	for i, n := range *srcParent {
		if n == srcNode {
			*srcParent = append((*srcParent)[:i], (*srcParent)[i+1:]...)
			break
		}
	}
	changed := !keysEqual(srcNode.Keys, newKeys)
	srcNode.replaceKeys(newKeys, nil,
		keyMask(srcNode.KeysBracketed, len(srcNode.Keys)), srcNode.BracketedClosed)
	rekeyBracketProvenance(srcNode, changed)
	*dstParent = append(*dstParent, srcNode)
	return nil
}

// nodeSubtreeContainsChildrenSlice reports whether target is &root.Children or
// the Children slice of any descendant under root (#20599).
func nodeSubtreeContainsChildrenSlice(root *Node, target *[]*Node) bool {
	if root == nil || target == nil {
		return false
	}
	if &root.Children == target {
		return true
	}
	for _, child := range root.Children {
		if nodeSubtreeContainsChildrenSlice(child, target) {
			return true
		}
	}
	return false
}

// childrenAtPath navigates to the node identified by path and returns a pointer
// to its children slice. An empty path returns the tree root's children. Like
// findNodeWithParent it resolves each level by FULL identity
// (matchNodeKeysFull, #15195 A01-06) so a destination parent in a rename/copy
// is never reached by descending through a first-key partial match. When a
// truncated prefix matches multiple siblings equally (#20650), it refuses with
// ErrAmbiguousPath rather than silently selecting the first sibling.
func (t *ConfigTree) childrenAtPath(path []string) (*[]*Node, error) {
	children := &t.Children
	pos := 0
	for pos < len(path) {
		var bestChild *Node
		bestConsumed := 0
		bestExact := false
		bestCount := 0
		for _, child := range *children {
			consumed := matchNodeKeysFull(child, path, pos)
			if consumed == 0 {
				continue
			}
			exact := consumed == len(child.Keys)
			if bestChild == nil || (exact && !bestExact) || (exact == bestExact && consumed > bestConsumed) {
				bestChild, bestConsumed, bestExact, bestCount = child, consumed, exact, 1
			} else if exact == bestExact && consumed == bestConsumed {
				bestCount++
			}
		}
		if bestChild == nil {
			return nil, fmt.Errorf("path element %q not found", path[pos])
		}
		if !bestExact && bestCount > 1 {
			return nil, fmt.Errorf("%w: %q matches %d siblings",
				ErrAmbiguousPath, strings.Join(path[:pos+bestConsumed], " "), bestCount)
		}
		children = &bestChild.Children
		pos += bestConsumed
	}
	return children, nil
}

// InsertBefore moves an existing element before another element in the same
// parent's children list. Both elements must exist under the same parent.
// elementPath is the full path to the element to move.
// refPath is the full path to the reference element.
func (t *ConfigTree) InsertBefore(elementPath, refPath []string) error {
	return t.insertRelative(elementPath, refPath, false)
}

// InsertAfter moves an existing element after another element in the same
// parent's children list.
func (t *ConfigTree) InsertAfter(elementPath, refPath []string) error {
	return t.insertRelative(elementPath, refPath, true)
}

func (t *ConfigTree) insertRelative(elementPath, refPath []string, after bool) error {
	if len(elementPath) == 0 || len(refPath) == 0 {
		return fmt.Errorf("empty path")
	}

	// Find the element and its parent children slice.
	elem, parentChildren, err := t.findNodeWithParent(elementPath)
	if err != nil {
		return fmt.Errorf("element not found: %s", strings.Join(elementPath, " "))
	}

	// Find the reference element — must be in the same parent.
	refNode, refParent, err := t.findNodeWithParent(refPath)
	if err != nil {
		return fmt.Errorf("reference not found: %s", strings.Join(refPath, " "))
	}

	// Both must share the same parent (same children slice).
	if parentChildren != refParent {
		return fmt.Errorf("elements must be siblings (same parent)")
	}

	if elem == refNode {
		return nil // already in position
	}

	// Find and remove the element from the children slice.
	elemIdx := -1
	for i, c := range *parentChildren {
		if c == elem {
			elemIdx = i
			break
		}
	}
	if elemIdx < 0 {
		return fmt.Errorf("element not found in parent")
	}
	*parentChildren = append((*parentChildren)[:elemIdx], (*parentChildren)[elemIdx+1:]...)

	// Find the reference's new index (may have shifted after removal).
	refIdx := -1
	for i, c := range *parentChildren {
		if c == refNode {
			refIdx = i
			break
		}
	}
	if refIdx < 0 {
		return fmt.Errorf("reference not found in parent")
	}

	// Insert before or after the reference.
	insertAt := refIdx
	if after {
		insertAt = refIdx + 1
	}

	// Grow and shift.
	*parentChildren = append(*parentChildren, nil)
	copy((*parentChildren)[insertAt+1:], (*parentChildren)[insertAt:])
	(*parentChildren)[insertAt] = elem
	return nil
}

// refreshDupKeysProvenance re-stamps an already-present duplicate leaf's
// authored quote AND bracket provenance from the CURRENT set command (#6673
// r11 B2, extended to brackets on #9881).
//
// SetPath's dedup arms short-circuit on keysEqual, which compares the key TEXT
// and nothing else. Two set commands with identical text but different quoting
// are not the same statement — `commands "set" system` and `commands set
// "system"` produce the same Keys and opposite groupings — so returning early
// left the FIRST command's mask describing the SECOND command's tokens. The
// lengths still agree, so nothing downstream can notice; the node simply
// carries a mask that was never authored for it. Measured before this fix:
// re-issuing the path with mask [true,false] left [false,true] in place and the
// group joined where it should have split.
//
// The bracket mask needs the same restamp for the same reason: `as-path AP1
// [0-9]+` and `as-path AP1 0-9 +` share their Keys text, so without it a
// re-issued bare line keeps a stale bracket bit (a false strict refusal) and
// a re-issued bracketed line keeps a bare nil (a missed refusal).
//
// The LATER command wins, which is what `set` means everywhere else here — the
// single-value arm a few lines up replaces the node outright for the same
// reason.
func refreshDupKeysProvenance(n *Node, quoted, grouped []bool, closed ...bool) {
	if n == nil {
		return
	}
	n.setKeysQuoted(quoted)
	n.setKeysBracketed(grouped, closed...)
}

// widenKeyCountToGroupEnd extends a node's key slice path[from:end) so that no
// authored bracket group is CUT IN HALF by it, and returns the new end (#6668).
//
// The flat-set walks split a path into nodes by consuming `1 + schema.args`
// tokens per level. That rule cannot express a container carrying more keys
// than its arity, which is exactly what a bracket list authored at a container
// position is — `interfaces [ ge-0/0/0 ge-0/0/1 ] { ... }` is ONE node with two
// keys. Replaying its flattened token run made the first token the container
// and demoted the rest to a LEAF, re-parenting the body under it; every token
// survived, so nothing downstream could notice.
//
// Overlap is the test, not "the group starts at from". A group need not begin
// where the node does: `security-zone [ trust dmz ]` puts the bracket on the
// node's SECOND and THIRD keys, and the arity rule would take
// ["security-zone","trust"] and leave `dmz` to open a node of its own, splitting
// one container into two.
//
// It only ever GROWS the slice, and THIS function is where that is decided —
// the call sites assign its result unconditionally rather than re-testing it,
// so the property has one owner and a change here is not silently masked by a
// second guard. A group shorter than the arity leaves the node exactly as the
// arity rule built it, so a malformed `[ x ]` at a two-token position cannot
// truncate a keyed container's identity and split one node into two. grouped
// may be nil, which is the pre-#6668 behaviour: nothing is widened.
func widenKeyCountToGroupEnd(grouped []bool, from, end int) int {
	if grouped == nil {
		return end
	}
	for k := from; k < end && k < len(grouped); k++ {
		if !grouped[k] {
			continue
		}
		j := k
		for j < len(grouped) && grouped[j] {
			j++
		}
		if j > end {
			end = j
		}
	}
	return end
}

// leafPromotableToContainer reports whether an existing same-key leaf may
// be promoted to a container when a later SetPath descends into it
// (#15696, generalizing #15682). Only two measured shapes qualify:
//
//   - `feed-name <feed>` under a `feed-server` (#15682): the bare leaf is
//     the same feed later refined with `path <path>`.
//   - a declared container with value args and children whose children
//     are all leaf schemas (children == nil && wildcard == nil), e.g.
//     RA `prefix <cidr>` (args:1, children are lifetime/flag leaves).
//     The bare `set ... prefix P` leaf and the later
//     `set ... prefix P no-autonomous` container are one prefix; leaving
//     both twins compiled duplicate conflicting PIOs.
//
// Everything else keeps the two-node split: policy `then permit`
// (args:0, children==nil) must stay split so the #3114/#3115/#3141
// gates (#3377) see the extended node, and wildcard containers with
// their own grouping rules are untouched.
func leafPromotableToContainer(nodeKeys []string, childSchema *schemaNode, path []string) bool {
	if len(nodeKeys) >= 2 && nodeKeys[0] == "feed-name" &&
		containsAnyOf(path, "feed-server") {
		return true
	}
	if childSchema == nil || childSchema.args <= 0 || childSchema.multi ||
		len(childSchema.children) == 0 {
		return false
	}
	for _, sub := range childSchema.children {
		if sub == nil || sub.children != nil || sub.wildcard != nil {
			return false
		}
	}
	return true
}

// bracketGroupStartLen reports the length of an authored bracket group that
// begins exactly at from, or 0 when from is not a group's first token (#6668).
// Used only where no schema level is available to supply a starting arity, so
// the group itself has to say where the node's keys end.
func bracketGroupStartLen(grouped []bool, from int) int {
	if grouped == nil || from < 0 || from >= len(grouped) || !grouped[from] {
		return 0
	}
	if from > 0 && grouped[from-1] {
		return 0 // continuation of an earlier group, not its start
	}
	n := 0
	for from+n < len(grouped) && grouped[from+n] {
		n++
	}
	return n
}

// SetPath inserts a leaf node at the given path in the tree.
// Intermediate block nodes are created as needed. The schema determines
// which keywords are containers (and how many extra args they consume)
// versus leaves (all remaining tokens form the leaf's Keys).
func (t *ConfigTree) SetPath(path []string) error {
	return t.SetPathQuoted(path, nil)
}

// SetPathQuoted is SetPath carrying per-token QUOTE PROVENANCE (#6673):
// quoted[i] reports whether path[i] was authored as a quoted string. Every
// node this call creates records the provenance of the path tokens that became
// its keys, so a reader that must tell a bracketed LIST from one multi-word
// unquoted statement (eventMultiWordLeafValues) is not left guessing from the
// token text. Pass nil — as plain SetPath does — when the path was synthesized
// rather than authored; the created nodes then carry no provenance, which is
// exactly the pre-#6673 state and never a false "this was bare" claim.
//
// quoted must be nil or the same length as path; a non-nil mismatched length
// is an error (#9899 F101), never silently misattributed to the wrong tokens.
func (t *ConfigTree) SetPathQuoted(path []string, quoted []bool) error {
	return t.SetPathQuotedGrouped(path, quoted, nil)
}

// SetPathQuotedGrouped is SetPathQuoted carrying per-token BRACKET GROUPING
// (#6668): grouped[i] reports whether path[i] was authored inside a
// `[ ... ]` list.
//
// WHAT THE GROUPING DECIDES, and why arity cannot decide it. This walk splits a
// flat path into nodes by consuming `1 + schema.args` tokens per level. That
// rule can express a container whose key count IS its arity and nothing wider,
// so a container node carrying a bracket list —
//
//	interfaces { [ ge-0/0/0 ge-0/0/1 ] { host-inbound-traffic { ... } } }
//	  -> ONE node, Keys=["ge-0/0/0","ge-0/0/1"], with the body as its children
//
// — had no flat spelling at all. Replaying its flattened token run made
// `ge-0/0/0` the container and demoted `ge-0/0/1` to the FIRST KEY OF A LEAF,
// with the whole body re-parented under it. Every token survived, so the
// corruption is invisible to a token-count or an idempotency check: re-running
// FormatSet over the damaged tree reproduces the SAME line, a fixed point.
//
// A bracket only ever WIDENS a key group — `nodeKeyCount` is raised to the run
// length, never lowered below `1 + args`. A short group at a wide position
// (`[ x ]` where the schema takes two tokens) therefore behaves exactly as the
// bare tokens would, rather than truncating the node's identity.
//
// grouped must be nil or the same length as path; a non-nil mismatched length
// is an error (#9899 F101), checked before any mutation. Nil is the pre-#6668
// behaviour: every group is one node's arity and nothing is widened. It is
// never a false "this was bare" claim — a nil mask asserts nothing.
func (t *ConfigTree) SetPathQuotedGrouped(path []string, quoted, grouped []bool, closed ...bool) error {
	if len(path) == 0 {
		return fmt.Errorf("empty path")
	}
	if quoted != nil && len(quoted) != len(path) {
		return fmt.Errorf("quoted mask length %d != path length %d", len(quoted), len(path))
	}
	if grouped != nil && len(grouped) != len(path) {
		return fmt.Errorf("grouped mask length %d != path length %d", len(grouped), len(path))
	}
	// #12674: policy-level `then <actions> from ...` has the same schema nesting
	// hazard as a term-level line, but its `then` is a distinct container.
	policyThenAt, policyFromAt, err := policyStatementThenFromSplit12674(path, quoted, grouped)
	if err != nil {
		return err
	}
	if policyFromAt >= 0 {
		return t.setPolicyStatementThenFrom12674(path, quoted, grouped, policyThenAt, policyFromAt, closed...)
	}
	// #12516: a then-first policy term line (`term T then accept from ...`)
	// is two statements, the term's `from` clause and its actions. Replay
	// both halves, or refuse a `from` that cannot be placed, before the
	// schema walk files the clause under an action where nothing reads it.
	thenAt, fromAt, err := policyTermThenFromSplit12516(path, quoted, grouped)
	if err != nil {
		return err
	}
	if fromAt >= 0 {
		return t.setPolicyTermThenFrom12516(path, quoted, grouped, thenAt, fromAt, closed...)
	}
	// quotedRange returns the provenance for path[from:to] — every node built
	// below takes its keys from exactly one CONTIGUOUS range of path (the
	// schema slice, plus any compound-key or trailing-value tokens, which are
	// consumed in order), so the mask is always this simple sub-slice.
	quotedRange := func(from, to int) []bool {
		if quoted == nil || from < 0 || to > len(quoted) || from > to {
			return nil
		}
		return quoted[from:to]
	}
	// groupedRange returns the bracket provenance for path[from:to], matching
	// quotedRange, so a node rebuilt from a flat line re-renders with the same
	// bracket the operator authored (#6668).
	groupedRange := func(from, to int) []bool {
		if grouped == nil || from < 0 || to > len(grouped) || from > to {
			return nil
		}
		return grouped[from:to]
	}
	current := &t.Children
	schema := setSchema
	// #8657: true when the walk has just descended into a `valueList` node, so
	// the tokens now being read are its MODIFIERS and must land as siblings of
	// each other rather than nesting.
	inValueListModifiers := false
	i := 0

	for i < len(path) {
		keyword := path[i]

		if schemaInterfaces != nil && schemaInterfaces.wildcard != nil &&
			schema == schemaInterfaces.wildcard.children["unit"] &&
			keyword == "family" && i+1 < len(path) &&
			familyElidedSibling12661(*current, path[i+1]) {
			return fmt.Errorf("cannot edit interface family %q while an elided or packed family sibling is present; re-author it with braces (#12661)", path[i+1])
		}
		keyStart := i

		// Look up keyword in current schema level (#9685: an apply statement at
		// a wildcard slot is the statement, not an instance name).
		childSchema := schemaChildFor(schema, keyword)

		if childSchema == nil {
			// #6668: an unmodeled position still honours an authored bracket
			// group that does not reach the end of the path — those tokens are
			// ONE node's keys and what follows is its body, so the node must be
			// a CONTAINER. Without this the whole tail collapses into a single
			// leaf and the body is fused onto the group's keys.
			if run := bracketGroupStartLen(grouped, i); run > 0 && i+run < len(path) {
				nodeKeys := path[i : i+run]
				i += run
				found := false
				for _, n := range *current {
					if !n.IsLeaf && keysEqual(n.Keys, nodeKeys) {
						current = &n.Children
						found = true
						break
					}
				}
				if !found {
					newNode := &Node{Keys: append([]string(nil), nodeKeys...)}
					newNode.setKeysQuoted(quotedRange(keyStart, i))
					newNode.setKeysBracketed(groupedRange(keyStart, i), closed...)
					*current = append(*current, newNode)
					current = &newNode.Children
				}
				schema = nil
				continue
			}
			// No schema match: all remaining tokens form a leaf node.
			// Skip if exact duplicate already exists.
			remaining := path[i:]
			for _, n := range *current {
				if n.IsLeaf && keysEqual(n.Keys, remaining) {
					refreshDupKeysProvenance(n, quotedRange(i, len(path)), groupedRange(i, len(path)), closed...)
					return nil
				}
			}
			leaf := &Node{
				Keys:   append([]string(nil), remaining...),
				IsLeaf: true,
			}
			leaf.setKeysQuoted(quotedRange(i, len(path)))
			leaf.setKeysBracketed(groupedRange(i, len(path)), closed...)
			*current = append(*current, leaf)
			return nil
		}

		// Consume keyword + extra args as this node's keys.
		nodeKeyCount := 1 + effectiveArgs15752(childSchema, path[i:], schema)
		// #6668: an authored bracket group carries the node's full key list,
		// which the arity rule cannot infer. widenKeyCountToGroupEnd owns the
		// widen-only rule; assign its result rather than re-testing it here.
		nodeKeyCount = widenKeyCountToGroupEnd(grouped, i, i+nodeKeyCount) - i
		if i+nodeKeyCount > len(path) {
			// Not enough tokens; treat remainder as leaf.
			leaf := &Node{
				Keys:   append([]string(nil), path[i:]...),
				IsLeaf: true,
			}
			leaf.setKeysQuoted(quotedRange(i, len(path)))
			leaf.setKeysBracketed(groupedRange(i, len(path)), closed...)
			*current = append(*current, leaf)
			return nil
		}

		nodeKeys := path[i : i+nodeKeyCount]
		i += nodeKeyCount

		// Compound key: children form part of the key rather than
		// separate hierarchy levels (e.g. "family inet6" is a single
		// node with Keys=["family","inet6"], not nested nodes).
		if childSchema.compoundKey && i < len(path) {
			if sub, ok := childSchema.children[path[i]]; ok {
				nodeKeys = append(append([]string(nil), nodeKeys...), path[i])
				i++
				childSchema = sub
			}
		}

		if i >= len(path) {
			// #9838: the path ends AT a named-instance slot — a schema
			// wildcard with children and no value args, e.g. `set
			// interfaces ge-0/0/0` or `set routing-instances ri1`. That
			// line is what FormatSet emits for an EMPTY BRACED container
			// (#9126), and Junos `set` creates the (empty) container — it
			// never creates a leaf at a container position. Rebuilding it
			// as a leaf corrupted the round trip: the replayed tree no
			// longer matched the authored one, and a no-op merge of
			// `ge-0/0/0 { }` into a configured instance appended a leaf
			// twin (terminal replay deduped leaves only), which the #9838
			// gate then refused — a spelling the operator never wrote.
			//
			// Scoped to wildcard instance slots on purpose. A DECLARED
			// child with children and value args (`flow-server <addr>`,
			// `next-hop <gw>`, `route <dst>`, `area <id>`) is a value
			// carrier at terminal and stays a leaf, exactly as today.
			if schema != nil && schema.wildcard != nil && childSchema == schema.wildcard &&
				childSchema.args == 0 && len(childSchema.children) > 0 &&
				!childSchema.multi && !childSchema.valueList {
				// Delta: terminal replay is IDENTITY-PRESERVING. A
				// same-key node in EITHER shape is the same statement —
				// flat `set` cannot spell the difference — so reuse it
				// and change nothing. Matching containers only twinned
				// legitimate bodyless leaves: `groups { G; }` plus an
				// empty merge refused as a duplicate group (#5180), and
				// an ip-monitoring address leaf plus its twin compiled
				// two targets whose weights the runtime sums
				// independently. Matching the leaf too preserves all
				// three: the configured container, the legitimate leaf,
				// AND a bare #9838 leaf, whose refusal evidence must
				// survive the replay.
				for _, n := range *current {
					if keysEqual(n.Keys, nodeKeys) {
						if n.IsLeaf {
							refreshDupKeysProvenance(n, quotedRange(keyStart, i), groupedRange(keyStart, i), closed...)
						}
						return nil
					}
				}
				// Container creation is scoped to the #9838 subjects:
				// top-level `interfaces` and `routing-instances`.
				// Pointer-compared, so the same stanza inside `groups`
				// qualifies while zone-member and RA `interfaces` do
				// not. Every other instance slot falls through to the
				// leaf path below, exactly as before this lane.
				if schema == schemaInterfaces || schema == schemaRoutingInstances {
					// P2 cross-root identity: the walk descended into
					// the FIRST same-named root, but the instance may
					// live in a LATER root — a raw LoadOverride retains
					// disjoint top-level stanzas (the parser appends
					// without merging), so creating here would twin it
					// across roots (a #5180 duplicate refusal for
					// interfaces, a doubled instance for
					// routing-instances). len(path)==2 proves the
					// parent is top-level; deeper paths carry their own
					// ancestry and must not consult top-level roots.
					// A match reuses without touching: no authored-leaf
					// conversion or deletion, ever.
					if len(path) == 2 {
						for _, root := range t.Children {
							if root == nil || root.Name() != path[0] {
								continue
							}
							for _, n := range root.Children {
								if keysEqual(n.Keys, nodeKeys) {
									return nil
								}
							}
						}
					}
					container := &Node{Keys: append([]string(nil), nodeKeys...)}
					container.setKeysQuoted(quotedRange(keyStart, i))
					container.setKeysBracketed(groupedRange(keyStart, i), closed...)
					*current = append(*current, container)
					return nil
				}
			}
			// No more tokens after this node: it's a leaf.
			if childSchema.args > 0 && !childSchema.multi && childSchema.children == nil {
				// Single-value leaf with no sub-structure (e.g. host-name, description): replace existing.
				// Nodes with children are named containers that may appear as terminal leaves
				// with different values (e.g. "interface eth0", "interface eth1").
				// Replace the first match and remove all subsequent duplicates.
				replaced := false
				filtered := (*current)[:0] // reuse backing array
				for _, n := range *current {
					if n.IsLeaf && len(n.Keys) > 0 && n.Keys[0] == nodeKeys[0] {
						if !replaced {
							// #15083: carry the first replaced node's
							// Inactive/Annotation — building a fresh node
							// dropped both, so re-setting (even to the
							// same value) silently re-activated the leaf
							// and lost its comment at the next commit.
							repl := &Node{
								Keys:       append([]string(nil), nodeKeys...),
								IsLeaf:     true,
								Inactive:   n.Inactive,
								Annotation: n.Annotation,
							}
							repl.setKeysQuoted(quotedRange(keyStart, i))
							repl.setKeysBracketed(groupedRange(keyStart, i), closed...)
							filtered = append(filtered, repl)
							replaced = true
						}
						// skip all duplicate entries
						continue
					}
					filtered = append(filtered, n)
				}
				if replaced {
					*current = filtered
					return nil
				}
			} else {
				// Flag leaf (args == 0) or multi-value leaf: skip if exact duplicate.
				for _, n := range *current {
					if n.IsLeaf && keysEqual(n.Keys, nodeKeys) {
						refreshDupKeysProvenance(n, quotedRange(keyStart, i), groupedRange(keyStart, i), closed...)
						return nil
					}
				}
			}
			leaf := &Node{
				Keys:   append([]string(nil), nodeKeys...),
				IsLeaf: true,
			}
			leaf.setKeysQuoted(quotedRange(keyStart, i))
			leaf.setKeysBracketed(groupedRange(keyStart, i), closed...)
			*current = append(*current, leaf)
			return nil
		}

		// More tokens follow. If the schema says this is a multi-value leaf
		// with no children, the remaining tokens are either sibling
		// statements at this level or trailing VALUE tokens belonging to
		// this leaf.
		//
		// (a) Next token is a known sibling keyword: emit this leaf and
		//     continue at the same level so remaining tokens become
		//     siblings (e.g. "match" children: destination-address any
		//     source-address any application any).
		//
		// (b) Next token is NOT a sibling: it is a trailing value for this
		//     same leaf. This is the flat-set bracket-list case (#2419):
		//     `set ... from protocol [ tcp udp icmp ]` arrives bracket-
		//     stripped as path [..., protocol, tcp, udp, icmp]. The
		//     hierarchical parser yields a SINGLE leaf
		//     Keys=[protocol tcp udp icmp]; the flat-set path must match
		//     that shape. Consume every following non-sibling token onto
		//     this node's keys and emit one leaf — never split the tail
		//     into an orphan child Keys=[udp icmp], which dropped all but
		//     the first list value at the compiler. A mid-key spelling like
		//     `destination-port 20000 to 20003` is handled the same way:
		//     none of "20000", "to", "20003" are siblings, so all land on
		//     the one leaf.
		// A multi leaf collapses a trailing value list onto ONE node. This
		// runs for a plain multi leaf (children == nil, the #2419 case) and,
		// via the valueList opt-in, for a multi leaf that ALSO declares
		// modifier children (the #3872 static `next-hop [ a b ]`, whose only
		// child is the `interface` modifier). A multi leaf WITH children that
		// does NOT opt in (every CoS named container) is untouched — the guard
		// keeps it on the container path below, exactly as before.
		if childSchema.multi && (childSchema.children == nil || childSchema.valueList) && i < len(path) {
			nextToken := path[i]
			_, nextIsSibling := schema.children[nextToken]
			if nextIsSibling && schema.packedValueSibling == nextToken && childSchema.groupReplace {
				// The destination NAT pool renders `address <ip> port <n>`
				// as one packed statement even though `port` is also a
				// standalone pool sibling. Keep flat replay in that
				// canonical shape; the pool compiler expands the packed run.
				nextIsSibling = false
			}
			// #9685: after an apply statement the remaining tokens are group
			// names, never an instance under this node's wildcard slot.
			// #16670: a leaf explicitly owning a value tail (source-pool
			// port range) also retains its operands ahead of the wildcard.
			// Other wildcard sibling handling remains unchanged.
			if !nextIsSibling && schema.wildcard != nil && childSchema != applyStatementSchema && !childSchema.absorbBeforeWildcard {
				nextIsSibling = true
			}
			// When the next token names a known child of THIS node (only
			// possible for a valueList node — plain multi leaves have no
			// children, so indexing a nil map yields ok == false), the
			// occurrence is a CONTAINER: fall through to the container path so
			// the modifier attaches as a child rather than being absorbed as a
			// bogus extra value.
			if _, nextIsChild := childSchema.children[nextToken]; !nextIsChild {
				if !nextIsSibling {
					// Trailing values for this leaf: absorb every following
					// token that is neither a sibling keyword nor a known
					// child so the flat-set list collapses onto one node,
					// matching the hierarchical AST. Wildcard parents reach
					// this path only for apply statements or a leaf explicitly
					// opting into value absorption ahead of that wildcard.
					nodeKeys = append([]string(nil), nodeKeys...)
					for i < len(path) {
						if schema.packedValueSibling == path[i] && childSchema.groupReplace {
							// Absorb the packed sibling and exactly its
							// declared value arity. Anything after that
							// belongs to the next schema walk step and must
							// remain visible to closed-world validation.
							packed := schema.children[path[i]]
							nodeKeys = append(nodeKeys, path[i])
							i++
							if packed != nil {
								for arg := 0; arg < packed.args && i < len(path); arg++ {
									nodeKeys = append(nodeKeys, path[i])
									i++
								}
							}
							break
						}
						if _, sib := schema.children[path[i]]; sib {
							break
						}
						if _, ch := childSchema.children[path[i]]; ch {
							break
						}
						nodeKeys = append(nodeKeys, path[i])
						i++
					}
				}
				// Dedup: skip if exact leaf already exists.
				dup := false
				for _, n := range *current {
					if n.IsLeaf && keysEqual(n.Keys, nodeKeys) {
						refreshDupKeysProvenance(n, quotedRange(keyStart, i), groupedRange(keyStart, i), closed...)
						dup = true
						break
					}
				}
				if !dup {
					listLeaf := &Node{
						Keys:   append([]string(nil), nodeKeys...),
						IsLeaf: true,
					}
					listLeaf.setKeysQuoted(quotedRange(keyStart, i))
					listLeaf.setKeysBracketed(groupedRange(keyStart, i), closed...)
					*current = append(*current, listLeaf)
				}
				if i >= len(path) {
					return nil
				}
				// Don't descend — continue at same level for next sibling.
				continue
			}
			// nextIsChild: fall through to the container path so the modifier
			// child (e.g. `interface`) attaches under this node.
		}

		// #8657: a schema node that declares NO sub-structure cannot be a
		// container, so descending into it is always wrong. Emit it as a leaf
		// and continue at THIS level, making the next token a SIBLING.
		//
		// Without this, `set system ntp server 1.2.3.4 prefer version 4` built
		//
		//	[server 1.2.3.4]
		//	  [prefer]
		//	    [version 4]      <- a CHILD of prefer
		//
		// and the compiler, which scans SIBLINGS of the server node, saw only
		// the first modifier. Everything after it was unreachable, so exactly
		// one modifier survived and which one depended on authoring ORDER. The
		// hierarchical spelling of the same config produced siblings and kept
		// both, so one configuration compiled two ways — the dual-shape
		// divergence class CLAUDE.md warns about.
		//
		// SCOPED TO valueList MODIFIERS, and the scope was measured rather than
		// reasoned. The obvious wider rule — "any node declaring no
		// sub-structure cannot be a container" — is true in the abstract and
		// breaks 23 cells across `pkg/api`, `pkg/cli` and `pkg/config`: the
		// `applications` / `application-set` bodies rely on the existing
		// descent for repeated childless keywords, and flattening them turns
		// one definition with members into several duplicate definitions.
		//
		// So this fires only for a modifier of a `valueList` node — the leaf
		// shape that declares BOTH values and modifier children, which is the
		// only place successive modifiers are expected to be siblings. A
		// container, a wildcard node, a compound key and every non-valueList
		// parent are untouched. `args` are already consumed into nodeKeys
		// above, so the leaf carries its own value.
		if inValueListModifiers && childSchema.children == nil && childSchema.wildcard == nil {
			// Absorb this modifier's own trailing VALUE tokens before emitting
			// it. `schema` here is the valueList node, so its children are the
			// modifier keywords: a following token that names one is the NEXT
			// modifier (a sibling), and anything else is a value belonging to
			// THIS one.
			//
			// Without this the arm emits `1 + args` tokens and orphans the
			// rest as bogus siblings, which the #2419 differential gate caught
			// on `static route ... next-hop <gw> interface a b` — a site that
			// agreed across all six spellings before and would have started
			// disagreeing. The gate found it; it was not reasoned out.
			nodeKeys = append([]string(nil), nodeKeys...)
			for i < len(path) {
				if _, sib := schema.children[path[i]]; sib {
					break
				}
				nodeKeys = append(nodeKeys, path[i])
				i++
			}
			dup := false
			for _, n := range *current {
				if n.IsLeaf && keysEqual(n.Keys, nodeKeys) {
					refreshDupKeysProvenance(n, quotedRange(keyStart, i), groupedRange(keyStart, i), closed...)
					dup = true
					break
				}
			}
			if !dup {
				modLeaf := &Node{
					Keys:   append([]string(nil), nodeKeys...),
					IsLeaf: true,
				}
				modLeaf.setKeysQuoted(quotedRange(keyStart, i))
				modLeaf.setKeysBracketed(groupedRange(keyStart, i), closed...)
				*current = append(*current, modLeaf)
			}
			continue
		}

		// This is a container (or a leaf with trailing value tokens).
		// Find or create matching node.
		found := false
		if editorRepeatedSiblingSchema12714(childSchema) {
			// Edit the sibling whose binding the compiler observes.
			if k := interfaceFilterSamplingSetTarget12508(*current, nodeKeys, schema, path[0] == "groups"); k >= 0 {
				n := (*current)[k]
				if n.IsLeaf {
					braceCompactStatement12508(n, nodeKeys, childSchema, quotedRange(keyStart, i), groupedRange(keyStart, i), closed...)
				}
				current = &n.Children
				found = true
			}
		} else if interfaceFamilyEditorSchema12661(schema, childSchema, nodeKeys, path[i+1:]) {
			// Interface compilers visit repeated family blocks in authored order.
			k := interfaceFamilyPathSetTarget12661(*current, nodeKeys, path[i+1:], path[0] == "groups")
			if k == -2 {
				return fmt.Errorf("cannot safely edit repeated interface family %q under groups; re-author the group with one family block (#12661)", strings.Join(nodeKeys, " "))
			}
			if k >= 0 {
				target := (*current)[k]
				current = &target.Children
				if keysEqual(target.Keys, []string{"family"}) {
					child := interfaceFamilySplitChild12661(target, nodeKeys[1], false)
					if child < 0 {
						child = interfaceFamilySplitChild12661(target, nodeKeys[1], true)
					}
					if child >= 0 {
						current = &target.Children[child].Children
					}
				}
				found = true
			}
		} else {
			for _, n := range *current {
				if keysEqual(n.Keys, nodeKeys) {
					// #15682/#15696: an existing leaf with the same keys is the
					// same statement now gaining children — the bare
					// `feed-name <feed>` later refined with `path <path>`
					// under the same feed-server, or a bare RA
					// `prefix <cidr>` later refined with a flag/lifetime.
					// Promote it (leafPromotableToContainer) instead of
					// appending a duplicate sibling container the compiler
					// would read as two entries.
					//
					// Scoped by leafPromotableToContainer: other
					// bare-leaf+extended pairs are meaningful two-node
					// shapes the strict gates inspect verbatim
					// (policy `then permit` + `then permit
					// application-services …`, #3114/#3115/#3141 via
					// #3377), and merging them would hide the specific
					// diagnostic those gates exist to emit.
					if n.IsLeaf && leafPromotableToContainer(nodeKeys, childSchema, path) {
						n.IsLeaf = false
					} else if n.IsLeaf {
						continue
					}
					current = &n.Children
					found = true
					break
				}
			}
		}
		if !found {
			newNode := &Node{
				Keys: append([]string(nil), nodeKeys...),
			}
			newNode.setKeysQuoted(quotedRange(keyStart, i))
			newNode.setKeysBracketed(groupedRange(keyStart, i), closed...)
			*current = append(*current, newNode)
			current = &newNode.Children
		}
		inValueListModifiers = childSchema.valueList
		schema = childSchema
	}

	return nil
}

// DeletePath removes a node at the given path from the tree.
// Uses the same schema-driven traversal as SetPath to navigate the tree,
// then removes the target node from its parent's Children slice.
func (t *ConfigTree) DeletePath(path []string) error {
	return t.DeletePathGrouped(path, nil)
}

// DeletePathGrouped is DeletePath carrying per-token BRACKET GROUPING (#6668),
// so a `delete` line replayed from `show | display set` navigates to the same
// node the matching `set` line built. Without it the walk re-splits a bracketed
// CONTAINER key group at the schema arity and reports the node missing.
// grouped must be nil or the same length as path; a non-nil mismatch is an
// error before any mutation (#9899 F101).
func (t *ConfigTree) DeletePathGrouped(path []string, grouped []bool) error {
	if len(path) == 0 {
		return fmt.Errorf("empty path")
	}
	if grouped != nil && len(grouped) != len(path) {
		return fmt.Errorf("grouped mask length %d != path length %d", len(grouped), len(path))
	}
	if err := refusePolicyTermThenFromEdit12516("delete", path, grouped); err != nil {
		return err
	}
	return deletePath(&t.Children, path, grouped, setSchema, 0)
}

func deletePath(current *[]*Node, path []string, grouped []bool, schema *schemaNode, i int) error {
	if i >= len(path) {
		return ErrPathNotFound
	}

	// #8992: before anything else at the TOP level, a fully elided stanza --
	// `system master-password ascii-text "x";` -- is ONE node whose Keys carry
	// the whole path, so no descent by container name can find it. Handled
	// here rather than in the not-found branch because the elided node may sit
	// beside a BRACED container of the same name, in which case the descent
	// succeeds, fails deeper, and reports "no node matching <leaf>" while the
	// elided node is never examined at all. See elided_delete_8992.go for the
	// bound: only a node encoding exactly ONE statement is removed.
	// #8997: at EVERY level, not just the top. An elided node can sit at any
	// depth -- `chassis { cluster strict-session-auth; }` puts it one level
	// down -- and restricting this to i == 0 meant a partially elided stanza
	// was never examined. `schema` is the schema node for the CURRENT
	// container, so the bound below is evaluated in the right scope; where the
	// descent has dropped the schema (nil) the check is skipped, which is the
	// conservative direction for a delete.
	if handled, err := editInterfaceFamily12661(current, path, grouped, schema, i, false, false); handled {
		return err
	}
	if schema != nil {
		// Repeated bindings with compiler-visible sibling semantics are
		// intercepted below; ordinary nodes retain first-match behavior.
		siblingSchema := schemaChildFor(schema, path[i])
		allSiblings := editorRepeatedSiblingSchema12714(siblingSchema)
		if !allSiblings && !(len(path[i:]) == 1 && isValueListMultiLeafToggleTail(path[i:], schema)) {
			if idx := findElidedNodeForPath(*current, path[i:], schema); idx >= 0 {
				// #15714: the elided node starts with an enclosing named
				// container and path targets a descendant packed inside it
				// (interface ge-0/0/0.0 passive). Whole-node removal would
				// delete the container and its braced body with it. Brace
				// the node into its container hierarchy and let the normal
				// descent remove only the descendant; otherwise the whole
				// node IS the addressed statement and is removed.
				if step, childSchema := elidedContainerDescendant15714(*current, path[i:], schema, idx); step > 0 {
					n := (*current)[idx]
					head := append([]string(nil), n.Keys[:step]...)
					saved := &Node{Keys: append([]string(nil), n.Keys...), KeysQuoted: append([]bool(nil), n.KeysQuoted...), KeysBracketed: append([]bool(nil), n.KeysBracketed...), BracketedClosed: n.BracketedClosed, IsLeaf: n.IsLeaf, Children: n.Children}
					braceCompactStatement12508(n, head, childSchema, sliceBoolElided15714(n.KeysQuoted, step), sliceBoolElided15714(n.KeysBracketed, step))
					if err := deletePath(&n.Children, path, grouped, childSchema, i+step); err != nil {
						restoreBracedElided15714(n, saved)
						return err
					}
					return nil
				}
				*current = append((*current)[:idx], (*current)[idx+1:]...)
				return nil
			}
		}
		// The stanza IS present, elided, but packed together with at least one
		// other statement on the same node. Removing the node would take the
		// others with it (#3846's fail-wide), and splitting it is
		// consumeNodeKeys work #8932 records as unfinished -- so refuse, and
		// say which.
		if keys := elidedPackedRunCarrying(*current, path[i:], schema); keys != nil {
			return fmt.Errorf("%w: %q is present in an ELIDED spelling packed together "+
				"with other statements on one line (%q), and deleting it would remove "+
				"them too. Re-author that line with braces around %q, then delete it "+
				"(#8992, #8932)",
				ErrPathNotFound, strings.Join(path, " "), strings.Join(keys, " "), path[len(path)-1])
		}
		// #9799: a LATER member of a bracketed group (`zgb` in `security-zone
		// [ zga zgb ]`) never matched the walk below and was reported as no
		// node. It is the same one-line group, so it gets the same guidance.
		// Value-list multi-leaves (`system-services [ all telnet except ]`,
		// `destination-port [ 22 20000 to 20003 443 ]`, etc.) are exempted
		// unless they carry a packed sibling statement on the same line
		// (`targets [ 10.0.0.1 10.0.0.2 ] version v2;`), mirroring
		// refusePackedMemberToggle (#19251, #20118).
		if isValueListMultiLeafToggleTail(path[i:], schema) {
			if keys := packedMultiLeafSiblingCarry(*current, path[i:], schema); keys != nil {
				return fmt.Errorf("%w: %q is one member of a group written on one line (%q), and "+
					"deleting it would remove the others too. Re-author that line with braces "+
					"around %q, then delete it (#9799, #8992)",
					ErrPathNotFound, strings.Join(path, " "), strings.Join(keys, " "), path[len(path)-1])
			}
		} else if keys := groupCarryingLaterMember9799(*current, path[i:]); keys != nil {
			return fmt.Errorf("%w: %q is one member of a group written on one line (%q), and "+
				"deleting it would remove the others too. Re-author that line with braces "+
				"around %q, then delete it (#9799, #8992)",
				ErrPathNotFound, strings.Join(path, " "), strings.Join(keys, " "), path[len(path)-1])
		}
		if allSiblings {
			if handled, err := deleteInterfaceFilterSampling12508(
				current, path, siblingSchema, i,
			); handled {
				return err
			}
		}
	}

	keyword := path[i]

	// Look up keyword in current schema level (#9685).
	childSchema := schemaChildFor(schema, keyword)

	if childSchema == nil {
		// #6668: an unmodeled position still honours an authored bracket group
		// that does not reach the end of the path — those tokens are ONE node's
		// keys and what follows is its body, so descend rather than treating
		// the whole tail as leaf keys.
		if run := bracketGroupStartLen(grouped, i); run > 0 && i+run < len(path) {
			nodeKeys := path[i : i+run]
			for _, n := range *current {
				if !n.IsLeaf && keysEqual(n.Keys, nodeKeys) {
					return deletePath(&n.Children, path, grouped, nil, i+run)
				}
			}
			return fmt.Errorf("%w: container %q does not exist", ErrPathNotFound, strings.Join(nodeKeys, " "))
		}
		// No schema match: remaining tokens form leaf keys, remove matching node.
		leafKeys := path[i:]
		return removeMatchingNode(current, leafKeys)
	}

	// Value-list multi-leaf (a `multi: true` leaf with a single value slot and
	// no children): the bracket-list class fixed on the read side in #2419 —
	// `from protocol [ tcp udp icmp ]`, policy match
	// source-/destination-address/application, host-inbound-traffic
	// system-services/protocols, apply-groups, domain-search, and friends. The
	// leaf carries its members on Keys[1:] AND/OR one child node per member
	// (the dual AST shape). A `delete ... protocol tcp` names a MEMBER of the
	// list, not the whole node — remove ONLY that member (or atomic compound
	// span such as `20000 to 20003`, `PL2 except`, or `10.0.0.0/8 restrict`)
	// and keep the rest (#3846, #20118), mirroring firewallMatchValues on the
	// read side. Whole-node atomic forms with non-splittable inline or braced
	// modifiers (`next-hop ... interface`, `archive-sites ... password`, etc.)
	// stay intact as a single unit so modifiers are never orphaned (#19251). A
	// bare `delete ... protocol` (no trailing member) still clears the whole
	// leaf. Without this branch removeMatchingNode prefix-matches the leaf by
	// its first key and deletes the ENTIRE list (a config-integrity fail-wide,
	// #3846), and a non-first member is undeletable.
	//
	// Gate on args == 1 so keyed multi entries (address <name> <prefix>,
	// args == 2; named containers with children such as `interfaces <name>`)
	// keep whole-node delete semantics. The valueList opt-in (#3872 static
	// `next-hop`) extends member-delete to a multi leaf that ALSO carries
	// modifier children (its `interface`), mirroring the read/render-side gate
	// flip: without this, `delete ... next-hop <gw>` prefix-matched and deleted
	// the WHOLE next-hop leaf, so deleting one gateway of a `[ a b ]` ECMP list
	// silently blackholed the healthy other path (Null0), and a non-first
	// member was undeletable — the exact #3846 delete-side fail-wide.
	if childSchema.multi && (childSchema.children == nil || childSchema.valueList) && childSchema.args == 1 {
		return removeMultiLeafMembers(current, keyword, path[i+1:], childSchema.valueList, schema, childSchema)
	}

	// Consume keyword + extra args as this node's keys.
	nodeKeyCount := 1 + effectiveArgs15752(childSchema, path[i:], schema)
	// #6668: widen to an authored bracket group's end, never narrower —
	// widenKeyCountToGroupEnd owns that rule.
	nodeKeyCount = widenKeyCountToGroupEnd(grouped, i, i+nodeKeyCount) - i
	if i+nodeKeyCount > len(path) {
		// Not enough tokens; treat remainder as leaf keys.
		leafKeys := path[i:]
		return removeMatchingNode(current, leafKeys)
	}

	nodeKeys := path[i : i+nodeKeyCount]
	i += nodeKeyCount

	// Compound key: consume child token as part of key.
	if childSchema.compoundKey && i < len(path) {
		if sub, ok := childSchema.children[path[i]]; ok {
			nodeKeys = append(append([]string(nil), nodeKeys...), path[i])
			i++
			childSchema = sub
		}
	}

	if i >= len(path) {
		// No more tokens: this container node itself is the target.
		return removeMatchingNode(current, nodeKeys)
	}

	// More tokens remain: find matching container and descend.
	for _, n := range *current {
		if !n.IsLeaf && keysEqual(n.Keys, nodeKeys) {
			return deletePath(&n.Children, path, grouped, childSchema, i)
		}
	}

	// #4423 M9: wrap ErrPathNotFound here too. This return fires when an
	// INTERMEDIATE container in the delete path is absent (more tokens remain
	// past a schema-matched container that is not configured) — the most common
	// defensive-remediation shape, e.g. `delete system services ssh` when
	// `system services` is not configured. The message text still starts with
	// "path not found: ...", but the tolerated-missing-delete carve-out in the
	// event-options batch now matches with errors.Is, so this MUST wrap the
	// sentinel or the container-miss delete aborts the batch (the exact
	// regression M9 exists to prevent).
	return fmt.Errorf("%w: container %q does not exist", ErrPathNotFound, strings.Join(nodeKeys, " "))
}

// DeactivatePath marks the node at the given path inactive (#2008 H1),
// implementing the Junos `deactivate <path>` verb. The node keeps its
// identity and children — it is excluded from compilation/application until
// re-activated, exactly like an `inactive:` marker in hierarchical text.
// Navigation reuses the same schema-driven traversal as SetPath/DeletePath
// so the path tokenization matches `show | display set` output (which emits
// `deactivate <path>` for every inactive node), making that output
// round-trippable. The target node must already exist — `display set`
// always emits the node's `set` line(s) before its `deactivate` line, so on
// reload the node is present by the time this runs.
func (t *ConfigTree) DeactivatePath(path []string) error {
	return t.DeactivatePathGrouped(path, nil)
}

// DeactivatePathGrouped is DeactivatePath carrying per-token BRACKET GROUPING
// (#6668). `show | display set` emits a node's `set` line(s) and then its
// `deactivate` line over the SAME tokens, so the two must tokenize into the
// same nodes; without the grouping the deactivate line re-split a bracketed
// container key group at the schema arity and reported the node missing, which
// on the load paths aborts the whole replay. grouped must be nil or the same
// length as path; a non-nil mismatch is an error before any mutation (#9899 F101).
func (t *ConfigTree) DeactivatePathGrouped(path []string, grouped []bool) error {
	if len(path) == 0 {
		return fmt.Errorf("empty path")
	}
	if grouped != nil && len(grouped) != len(path) {
		return fmt.Errorf("grouped mask length %d != path length %d", len(grouped), len(path))
	}
	if err := refusePolicyTermThenFromEdit12516("deactivate", path, grouped); err != nil {
		return err
	}
	return setInactiveAtPath(&t.Children, path, grouped, setSchema, 0, true)
}

// ActivatePath clears the inactive marker on the node at the given path
// (#2008 H1), implementing the Junos `activate <path>` verb. The target
// node must already exist.
func (t *ConfigTree) ActivatePath(path []string) error {
	return t.ActivatePathGrouped(path, nil)
}

// ActivatePathGrouped is ActivatePath carrying per-token BRACKET GROUPING
// (#6668). See DeactivatePathGrouped. grouped must be nil or the same length
// as path; a non-nil mismatch is an error before any mutation (#9899 F101).
func (t *ConfigTree) ActivatePathGrouped(path []string, grouped []bool) error {
	if len(path) == 0 {
		return fmt.Errorf("empty path")
	}
	if grouped != nil && len(grouped) != len(path) {
		return fmt.Errorf("grouped mask length %d != path length %d", len(grouped), len(path))
	}
	if err := refusePolicyTermThenFromEdit12516("activate", path, grouped); err != nil {
		return err
	}
	return setInactiveAtPath(&t.Children, path, grouped, setSchema, 0, false)
}

// setInactiveAtPath navigates to the node identified by path (using the
// same schema-driven traversal as deletePath) and sets its Inactive flag to
// the requested value. It does NOT create missing nodes — deactivate /
// activate toggle an existing statement.
func setInactiveAtPath(current *[]*Node, path []string, grouped []bool, schema *schemaNode, i int, inactive bool) error {
	if i >= len(path) {
		return fmt.Errorf("path not found")
	}

	// #9793: refuse a toggle addressed to one member of a grouped or packed
	// node before the elided-node match below prefix-matches the whole node.
	if schema != nil {
		if err := refusePackedMemberToggle(*current, path, i, schema, inactive); err != nil {
			return err
		}
	}

	if handled, err := editInterfaceFamily12661(current, path, grouped, schema, i, true, inactive); handled {
		return err
	}

	// Match DeletePath's bounded elided-node handling (#8992/#8997). A fully
	// elided statement is stored as one node carrying the complete key path,
	// not as the container nodes the schema walk expects. Only toggle a node
	// proven to encode exactly one statement, and preserve repeated-sibling
	// semantics handled by the specialized editor below.
	if schema != nil {
		childSchema := schemaChildFor(schema, path[i])
		if !editorRepeatedSiblingSchema12714(childSchema) && !isValueListMultiLeafToggleTail(path[i:], schema) {
			if idx := findElidedNodeForPath(*current, path[i:], schema); idx >= 0 {
				// #15714: a descendant address inside a container-headed
				// elided node (deactivate ... interface ge-0/0/0.0 passive
				// on `interface ge-0/0/0.0 passive;`) must toggle only
				// the descendant, never the enclosing container node, and
				// never its braced body with it. Brace first, then let
				// the normal descent toggle the descendant.
				if step, cs := elidedContainerDescendant15714(*current, path[i:], schema, idx); step > 0 {
					n := (*current)[idx]
					head := append([]string(nil), n.Keys[:step]...)
					saved := &Node{Keys: append([]string(nil), n.Keys...), KeysQuoted: append([]bool(nil), n.KeysQuoted...), KeysBracketed: append([]bool(nil), n.KeysBracketed...), BracketedClosed: n.BracketedClosed, IsLeaf: n.IsLeaf, Children: n.Children}
					braceCompactStatement12508(n, head, cs, sliceBoolElided15714(n.KeysQuoted, step), sliceBoolElided15714(n.KeysBracketed, step))
					if err := setInactiveAtPath(&n.Children, path, grouped, cs, i+step, inactive); err != nil {
						restoreBracedElided15714(n, saved)
						return err
					}
					return nil
				}
				if len((*current)[idx].Keys) == len(path)-i {
					(*current)[idx].Inactive = inactive
					return nil
				}
			}
		}
	}
	keyword := path[i]

	childSchema := schemaChildFor(schema, keyword) // #9685

	if childSchema == nil {
		// #6668: honour an authored bracket group at an unmodeled position —
		// see the matching branch in deletePath.
		if run := bracketGroupStartLen(grouped, i); run > 0 && i+run < len(path) {
			nodeKeys := path[i : i+run]
			for _, n := range *current {
				if !n.IsLeaf && keysEqual(n.Keys, nodeKeys) {
					return setInactiveAtPath(&n.Children, path, grouped, nil, i+run, inactive)
				}
			}
			return fmt.Errorf("path not found: container %q does not exist", strings.Join(nodeKeys, " "))
		}
		// No schema match: remaining tokens form leaf keys.
		return markMatchingNodeInactive(current, path[i:], inactive)
	}
	if editorRepeatedSiblingSchema12714(childSchema) {
		if handled, err := setInterfaceFilterSamplingInactive12508(
			current, path, childSchema, i, inactive,
		); handled {
			return err
		}
	}

	// Value-list multi-leaf: the same bracket-list class deletePath intercepts
	// (see the deletePath comment). A `multi: true` leaf with a single value slot
	// and no children (or a valueList leaf with modifier children, #3872) carries
	// its members on Keys[1:] AND/OR one child node per member — the #2419 dual
	// AST shape. Without this branch the schema-driven consumption below eats the
	// first member as an extra key (nodeKeyCount == 2), then treats the remaining
	// members as container tokens and errors ("container \"protocol tcp\" does not
	// exist"): the display-set emit of an inactive bracket leaf is exactly
	// `deactivate ... from protocol tcp udp icmp`, so an inactive multi-value leaf
	// did NOT round-trip — it reloaded ACTIVE (#3975, the deactivate-side
	// counterpart of the #3846 delete-side fail). Route it through the member
	// matcher instead: a bare `deactivate ... protocol` toggles every matching
	// leaf; naming every member toggles the whole leaf in place (preserving #3975
	// whole-list display-set round-trip); naming a proper subset splits the flat/
	// bracket leaf into contiguous runs by Inactive state (#19251) so remaining
	// active members stay active and filter/policy/NAT matches never widen to
	// any. Gate on args == 1 so keyed multi entries (address <name> <prefix>,
	// args == 2) keep whole-node toggle semantics, and let paths into a valueList
	// node's modifier child (`next-hop <gw> interface`) fall through to container
	// descent.
	if isValueListMultiLeafToggleTail(path[i:], schema) {
		return markMultiLeafMembersInactive(current, keyword, path[i+1:], schema, childSchema, inactive)
	}

	nodeKeyCount := 1 + effectiveArgs15752(childSchema, path[i:], schema)
	// #6668: widen to an authored bracket group's end, never narrower —
	// widenKeyCountToGroupEnd owns that rule.
	nodeKeyCount = widenKeyCountToGroupEnd(grouped, i, i+nodeKeyCount) - i
	if i+nodeKeyCount > len(path) {
		return markMatchingNodeInactive(current, path[i:], inactive)
	}

	nodeKeys := path[i : i+nodeKeyCount]
	i += nodeKeyCount

	// Compound key: consume child token as part of key.
	if childSchema.compoundKey && i < len(path) {
		if sub, ok := childSchema.children[path[i]]; ok {
			nodeKeys = append(append([]string(nil), nodeKeys...), path[i])
			i++
			childSchema = sub
		}
	}

	if i >= len(path) {
		// No more tokens: this node itself is the target.
		return markMatchingNodeInactive(current, nodeKeys, inactive)
	}

	// More tokens remain: find matching container and descend.
	for _, n := range *current {
		if !n.IsLeaf && keysEqual(n.Keys, nodeKeys) {
			return setInactiveAtPath(&n.Children, path, grouped, childSchema, i, inactive)
		}
	}

	return fmt.Errorf("path not found: container %q does not exist", strings.Join(nodeKeys, " "))
}

// markMatchingNodeInactive sets the Inactive flag on the first node whose
// keys match targetKeys (prefix matching, mirroring removeMatchingNode).
func markMatchingNodeInactive(nodes *[]*Node, targetKeys []string, inactive bool) error {
	for _, n := range *nodes {
		if keysMatch(n.Keys, targetKeys) {
			n.Inactive = inactive
			return nil
		}
	}
	return fmt.Errorf("path not found: no node matching %q", strings.Join(targetKeys, " "))
}

// removeMatchingNode removes the first node whose keys match targetKeys
// (using prefix matching) from the nodes slice.
func removeMatchingNode(nodes *[]*Node, targetKeys []string) error {
	for i, n := range *nodes {
		if keysMatch(n.Keys, targetKeys) {
			*nodes = append((*nodes)[:i], (*nodes)[i+1:]...)
			return nil
		}
	}
	return fmt.Errorf("%w: no node matching %q", ErrPathNotFound, strings.Join(targetKeys, " "))
}

// editorRepeatedSiblingSchema12714 identifies repeated container bindings
// with compiler-visible sibling semantics. Interface filter/sampling retains
// #12508 behavior; inet DHCP, DHCPv6 client, and forwarding-options sampling
// were updated to read repeated siblings in authored order by #12595.
func editorRepeatedSiblingSchema12714(candidate *schemaNode) bool {
	if interfaceFilterSamplingSchema12508(candidate) {
		return true
	}
	if candidate == nil {
		return false
	}
	if schemaInterfaces != nil && schemaInterfaces.wildcard != nil {
		unit := schemaInterfaces.wildcard.children["unit"]
		if unit != nil {
			family := unit.children["family"]
			if family != nil {
				inet, inet6 := family.children["inet"], family.children["inet6"]
				if inet != nil && candidate == inet.children["dhcp"] {
					return true
				}
				if inet6 != nil && candidate == inet6.children["dhcpv6-client"] {
					return true
				}
			}
		}
	}
	return schemaForwardingOptions != nil &&
		candidate == schemaForwardingOptions.children["sampling"]
}

// interfaceFilterSamplingSchema12508 identifies the interface-family filter
// and sampling nodes affected by the editor/compiler mismatch. The `groups`
// schema reuses these pointers, so SetPath tells the set-target selection
// when a group body's apply-groups expansion keeps the first sibling.
func interfaceFilterSamplingSchema12508(candidate *schemaNode) bool {
	if candidate == nil || schemaInterfaces == nil || schemaInterfaces.wildcard == nil {
		return false
	}
	unit := schemaInterfaces.wildcard.children["unit"]
	if unit == nil {
		return false
	}
	family := unit.children["family"]
	if family == nil {
		return false
	}
	inet := family.children["inet"]
	inet6 := family.children["inet6"]
	return inet != nil && (candidate == inet.children["filter"] || candidate == inet.children["sampling"]) ||
		inet6 != nil && (candidate == inet6.children["filter"] || candidate == inet6.children["sampling"])
}

// interfaceFamilyEditorSchema12661 recognizes compound and split interface
// family levels, without broadening sibling handling to other schemas.
func interfaceFamilyEditorSchema12661(parent, candidate *schemaNode, keys, rest []string) bool {
	if schemaInterfaces == nil || schemaInterfaces.wildcard == nil {
		return false
	}
	unit := schemaInterfaces.wildcard.children["unit"]
	family := unit.children["family"]
	if len(rest) == 0 {
		return false
	}
	if parent == unit && len(keys) == 2 && keys[0] == "family" {
		return family.children[keys[1]] == candidate
	}
	if parent == unit && candidate == family && len(keys) == 1 && keys[0] == "family" {
		return family.children[rest[0]] != nil
	}
	return parent == family && len(keys) == 1 && family.children[keys[0]] == candidate
}

// familyElidedSibling12661 reports a packed family leaf, either directly under
// the unit or as an address-family child of a split `family` container.
func familyElidedSibling12661(nodes []*Node, name string) bool {
	for _, n := range nodes {
		if n == nil {
			continue
		}
		if n.IsLeaf && keysMatch(n.Keys, []string{"family", name}) {
			return true
		}
		if !n.IsLeaf && keysEqual(n.Keys, []string{"family"}) {
			for _, child := range n.Children {
				if child != nil && child.IsLeaf && keysMatch(child.Keys, []string{name}) {
					return true
				}
			}
		}
	}
	return false
}

// interfaceFamilyPathSetTarget12661 chooses the last active compiler-visible
// family block, including separate family/inet nodes. Group set refuses
// repeated family siblings because group merge precedence is not equivalent
// to the filter/sampling sibling rule.
func interfaceFamilyPathSetTarget12661(nodes []*Node, keys, rest []string, firstWins bool) int {
	target, inactive, live, matchCount := -1, -1, false, 0

	for i, n := range nodes {
		if n == nil || n.IsLeaf {
			continue
		}
		matches := keysEqual(n.Keys, keys)
		if !matches && len(keys) == 2 && keys[0] == "family" && keysEqual(n.Keys, []string{"family"}) {
			matches = interfaceFamilySplitChild12661(n, keys[1], false) >= 0 ||
				interfaceFamilySplitChild12661(n, keys[1], true) >= 0
		}
		if !matches {
			continue
		}
		matchCount++
		if keysEqual(n.Keys, []string{"family"}) {
			for _, child := range n.Children {
				if child != nil && keysEqual(child.Keys, []string{keys[1]}) {
					matchCount++
				}
			}
			matchCount-- // the split parent represents one family sibling
		}
		isInactive := n.Inactive
		if keysEqual(n.Keys, []string{"family"}) {
			child := interfaceFamilySplitChild12661(n, keys[1], false)
			if child < 0 {
				child = interfaceFamilySplitChild12661(n, keys[1], true)
			}
			if child >= 0 {
				isInactive = n.Inactive || n.Children[child].Inactive
			}
		}
		if isInactive {
			if inactive < 0 || !firstWins {
				inactive = i
			}
		} else {
			if firstWins {
				if !live {
					live, target = true, i
				}
			} else {
				live, target = true, i
			}
		}
	}
	if firstWins && matchCount > 1 {
		return -2
	}
	if !live {
		return inactive
	}
	return target
}

func interfaceFamilySplitChild12661(n *Node, name string, chooseInactive bool) int {
	selected := -1
	for i, child := range n.Children {
		if child == nil || !keysEqual(child.Keys, []string{name}) {
			continue
		}
		if chooseInactive && child.Inactive {
			selected = i
		} else if !chooseInactive && !child.Inactive {
			selected = i
		}
	}
	return selected
}

// editInterfaceFamily12661 applies family-path mutations to every matching
// compound or split family block. Compiler traversal visits all such blocks.
func editInterfaceFamily12661(
	nodes *[]*Node, path []string, grouped []bool, parent *schemaNode, i int,
	inactiveVerb bool, inactive bool,
) (bool, error) {
	if schemaInterfaces == nil || schemaInterfaces.wildcard == nil || parent != schemaInterfaces.wildcard.children["unit"] ||
		i+1 >= len(path) || path[i] != "family" {
		return false, nil
	}
	familySchema := parent.children["family"]
	name := path[i+1]
	afSchema := familySchema.children[name]
	if afSchema == nil {
		return false, nil
	}
	if familyElidedSibling12661(*nodes, name) {
		return true, fmt.Errorf("cannot mutate interface family %q while an elided or packed family sibling is present; re-author it with braces (#12661)", name)
	}
	original := nodes
	working := cloneNodes(*nodes)
	nodes = &working
	tail := path[i+2:]
	tailGrouped := grouped
	if grouped != nil {
		tailGrouped = grouped[i+2:]
	}
	matched := false
	remove := func(slice *[]*Node, index int) {
		*slice = append((*slice)[:index], (*slice)[index+1:]...)
	}
	apply := func(af *Node) error {
		if len(tail) == 0 {
			if inactiveVerb {
				af.Inactive = inactive
			}
			return nil
		}
		if inactiveVerb {
			return setInactiveAtPath(&af.Children, tail, tailGrouped, afSchema, 0, inactive)
		}
		return deletePath(&af.Children, tail, tailGrouped, afSchema, 0)
	}
	for ni := 0; ni < len(*nodes); {
		n := (*nodes)[ni]
		if n == nil {
			ni++
			continue
		}
		if keysEqual(n.Keys, []string{"family", name}) {
			if len(tail) == 0 && !inactiveVerb {
				remove(nodes, ni)
				matched = true
				continue
			}
			if err := apply(n); err != nil {
				if isInterfaceFamilyMutationRefusal12661(err) {
					return true, err
				}
			} else {
				matched = true
			}
			ni++
			continue
		}
		if !keysEqual(n.Keys, []string{"family"}) {
			ni++
			continue
		}
		for ai := 0; ai < len(n.Children); {
			af := n.Children[ai]
			if af == nil || !keysEqual(af.Keys, []string{name}) {
				ai++
				continue
			}
			if len(tail) == 0 && !inactiveVerb {
				remove(&n.Children, ai)
				matched = true
				continue
			}
			if err := apply(af); err != nil {
				if isInterfaceFamilyMutationRefusal12661(err) {
					return true, err
				}
			} else {
				matched = true
			}
			ai++
		}
		if len(n.Children) == 0 && !inactiveVerb && len(tail) == 0 {
			remove(nodes, ni)
			continue
		}
		ni++
	}
	if !matched {
		return false, nil
	}
	*original = working
	return true, nil
}

func isInterfaceFamilyMutationRefusal12661(err error) bool {
	if strings.Contains(err.Error(), "Re-author that line") {
		return true
	}
	return !errors.Is(err, ErrPathNotFound) && !strings.HasPrefix(err.Error(), "path not found:")
}

// interfaceFilterSamplingSetTarget12508 returns the index of the repeated
// binding sibling a set must edit, or -1 to append a new block.
//
// Filter/sampling contract (unchanged): the compiler reads siblings in
// order, so the last active sibling supplies the binding: a braced one is
// edited and a compact one is shadowed by the appended block (a stale
// compact statement may remain rendered). Apply-groups expansion keeps the
// first group sibling instead (firstWins), so there the first active braced
// or compact single-statement sibling is edited and the caller braces a
// compact one in place. Bare and packed leaves are skipped under groups, as
// the earlier first-block walk skipped them; commit refuses a packed filter
// binding (#10293).
//
// DHCP/DHCPv6-client/forwarding-options sampling summary: later active
// siblings determine DHCP/client scalar values and merge duplicate
// forwarding-options sampling instances in author order (#19484). Apply-groups
// expansion keeps the first group sibling instead (firstWins). With no active
// stays in the inactive statement that activation makes effective (the last
// one, or the first under groups), so set never activates a deactivated
// binding.
func interfaceFilterSamplingSetTarget12508(nodes []*Node, nodeKeys []string, schema *schemaNode, firstWins bool) int {
	target, inactive, live := -1, -1, false
	for k, n := range nodes {
		if n == nil || len(n.Keys) == 0 || n.Keys[0] != nodeKeys[0] {
			continue
		}
		editable := editableStatement12508(n, nodeKeys, schema)
		switch {
		case n.Inactive:
			if editable && (inactive < 0 || !firstWins) {
				inactive = k
			}
		case !firstWins:
			live, target = true, -1
			if editable && !n.IsLeaf {
				target = k
			}
		default:
			live = true
			if editable && target < 0 {
				target = k
			}
		}
	}
	if !live {
		return inactive
	}
	return target
}

// editableStatement12508 reports whether n is a braced filter/sampling block
// or a compact leaf carrying exactly one statement, which
// braceCompactStatement12508 can brace in place.
func editableStatement12508(n *Node, nodeKeys []string, schema *schemaNode) bool {
	if !n.IsLeaf {
		return keysEqual(n.Keys, nodeKeys)
	}
	return keysMatch(n.Keys, nodeKeys) && len(n.Keys) > len(nodeKeys) &&
		elidedNodeIsExactlyOneStatement(n, schema)
}

// braceCompactStatement12508 rewrites a compact single-statement leaf such as
// `filter input A;` into its braced form in place, expanding packed tails
// through the container schema so nested paths become real AST containers.
// The node keeps its sibling position and inactive marker. Any authored
// braced body (n.Children) is carried into the expansion: packedBodyChildren
// attaches it under the deepest packed statement or as a sibling root
// (#14415), so bracing a mixed packed+braced node never drops authored
// configuration (triple-review 15915 B1).
func braceCompactStatement12508(n *Node, nodeKeys []string, schema *schemaNode, quoted, bracketed []bool, closed ...bool) {
	oldKeys, oldQuoted, oldBracketed := n.Keys, n.KeysQuoted, n.KeysBracketed
	packed := &Node{Keys: oldKeys, Children: n.Children}
	if len(oldQuoted) == len(oldKeys) {
		packed.setKeysQuoted(oldQuoted)
	}
	if len(oldBracketed) == len(oldKeys) {
		packed.setKeysBracketed(oldBracketed)
	}
	children := packedBodyChildren(packed, schema)
	markPackedBodyLeaves(children, schema)
	closedState := n.BracketedClosed
	if len(closed) > 0 {
		closedState = closed[0]
	}
	n.replaceKeys(nodeKeys, quoted, bracketed, closedState)
	n.IsLeaf = false
	n.Children = children
}

// markPackedBodyLeaves restores the parser's leaf flags on schema-expanded
// nodes before they are inserted into the mutable AST. A node that
// carries ANY children is never marked leaf: the parser only gives
// IsLeaf to childless statements (`system-services` with its `ssh`
// child parses as a container), and the serializers (Format,
// FormatSet, XML/JSON) branch on IsLeaf and emit only the key path for
// a leaf, silently dropping a leaf-marked node's children (re-review
// 15915r: a preserved braced body marked leaf vanished from both
// serializers and was lost on reload). Schema-leaf LIST constructs
// keep their values on Keys, not in Children, so this costs them
// nothing; a node with real child statements IS a container.
func markPackedBodyLeaves(nodes []*Node, parentSchema *schemaNode) {
	for _, node := range nodes {
		if node == nil || len(node.Keys) == 0 {
			continue
		}
		childSchema := resolveSchemaChild(parentSchema, node.Keys[0])
		if childSchema == nil {
			continue
		}
		_, childSchema = consumeNodeKeys(node.Keys, childSchema)
		node.IsLeaf = len(node.Children) == 0 && len(childSchema.children) == 0 && childSchema.wildcard == nil
		markPackedBodyLeaves(node.Children, childSchema)
	}
}

// sliceBoolElided15714 returns the first n entries of a provenance mask,
// or nil when the mask does not cover the head keys (#15714). A nil result
// is the unknown-provenance shape: braceCompactStatement12508 stores it as
// unknown rather than asserting every head key was bare.
func sliceBoolElided15714(mask []bool, n int) []bool {
	if len(mask) < n {
		return nil
	}
	return append([]bool(nil), mask[:n]...)
}

// restoreBracedElided15714 re-elides a node from its saved pre-brace
// shape when a braced descendant edit fails, so the operator's original
// compact spelling survives a no-op error (#15714). Both #15714 call
// sites restore on ANY error from the braced descent: those errors mean
// the addressed edit did not commit, so leaving the re-spelled shape
// would be a silent rewrite on a refused edit (triple-review 15915 M3;
// the previous refusal-class-only gate kept only ErrPathNotFound /
// "path not found"-prefixed errors restored).
func restoreBracedElided15714(n *Node, saved *Node) {
	if n == nil || saved == nil {
		return
	}
	n.replaceKeys(saved.Keys, saved.KeysQuoted, saved.KeysBracketed, saved.BracketedClosed)
	n.IsLeaf = saved.IsLeaf
	n.Children = saved.Children
}

// deleteInterfaceFilterSampling12508 removes the compiler-visible binding
// across every repeated sibling. Compact leaves live beside braced containers;
// both representations must be cleared or a stale value can become effective.
func deleteInterfaceFilterSampling12508(
	nodes *[]*Node, path []string, containerSchema *schemaNode, i int,
) (bool, error) {
	keyCount := 1 + containerSchema.args
	if i+keyCount > len(path) {
		return false, nil
	}
	nodeKeys := path[i : i+keyCount]
	if i+keyCount == len(path) {
		if removeAllMatchingNodes12508(nodes, nodeKeys) {
			return true, nil
		}
		return true, fmt.Errorf("%w: no node matching %q",
			ErrPathNotFound, strings.Join(nodeKeys, " "))
	}

	targetKeys := path[i:]
	childKeys := path[i+keyCount:]
	if deepRepeatedSiblingSchema12761(containerSchema) {
		for _, n := range *nodes {
			if n != nil && !n.IsLeaf && keysEqual(n.Keys, nodeKeys) &&
				repeatedSiblingHasUnsafeElidedMatch12761(n, childKeys, containerSchema) {
				return true, fmt.Errorf("%w: cannot safely delete %q because a matching elided node also carries another statement",
					ErrPathNotFound, strings.Join(targetKeys, " "))
			}
		}
	}
	matched := false
	for k := len(*nodes) - 1; k >= 0; k-- {
		n := (*nodes)[k]
		if n == nil || len(n.Keys) == 0 || n.Keys[0] != nodeKeys[0] {
			continue
		}
		if n.IsLeaf {
			if keysMatch(n.Keys, targetKeys) {
				*nodes = append((*nodes)[:k], (*nodes)[k+1:]...)
				matched = true
			}
			continue
		}
		if keysEqual(n.Keys, nodeKeys) {
			if deepRepeatedSiblingSchema12761(containerSchema) {
				if deleteBelowRepeatedSibling12714(n, childKeys, containerSchema) {
					matched = true
				}
			} else if removeAllMatchingNodes12508(&n.Children, childKeys) {
				matched = true
			}
		}
	}
	if matched {
		return true, nil
	}
	return true, fmt.Errorf("%w: no node matching %q",
		ErrPathNotFound, strings.Join(targetKeys, " "))
}

// setInterfaceFilterSamplingInactive12508 applies deactivate/activate to every
// matching sibling so no surviving binding contradicts the editor operation.
func setInterfaceFilterSamplingInactive12508(
	nodes *[]*Node, path []string, containerSchema *schemaNode, i int, inactive bool,
) (bool, error) {
	keyCount := 1 + containerSchema.args
	if i+keyCount > len(path) {
		return false, nil
	}
	nodeKeys := path[i : i+keyCount]
	targetKeys := path[i:]
	if i+keyCount == len(path) {
		if markAllMatchingNodesInactive12508(nodes, nodeKeys, inactive) > 0 {
			return true, nil
		}
		return true, fmt.Errorf("path not found: no node matching %q", strings.Join(nodeKeys, " "))
	}

	childKeys := path[i+keyCount:]
	matched := false
	for _, n := range *nodes {
		if n == nil || len(n.Keys) == 0 || n.Keys[0] != nodeKeys[0] {
			continue
		}
		if n.IsLeaf {
			if keysMatch(n.Keys, targetKeys) {
				n.Inactive = inactive
				matched = true
			}
			continue
		}
		if keysEqual(n.Keys, nodeKeys) {
			if deepRepeatedSiblingSchema12761(containerSchema) {
				if markBelowRepeatedSiblingInactive12714(n, childKeys, inactive, containerSchema) {
					matched = true
				}
			} else if markAllMatchingNodesInactive12508(&n.Children, childKeys, inactive) > 0 {
				matched = true
			}
		}
	}
	if matched {
		return true, nil
	}
	return true, fmt.Errorf("path not found: no node matching %q", strings.Join(targetKeys, " "))
}

func removeAllMatchingNodes12508(nodes *[]*Node, targetKeys []string) bool {
	matched := false
	kept := (*nodes)[:0]
	for _, n := range *nodes {
		if n != nil && keysMatch(n.Keys, targetKeys) {
			matched = true
			continue
		}
		kept = append(kept, n)
	}
	if matched {
		*nodes = kept
	}
	return matched
}

func markAllMatchingNodesInactive12508(nodes *[]*Node, targetKeys []string, inactive bool) int {
	matched := 0
	for _, n := range *nodes {
		if n != nil && keysMatch(n.Keys, targetKeys) {
			n.Inactive = inactive
			matched++
		}
	}
	return matched
}

// deleteBelowRepeatedSibling12714 descends through keyed child containers,
// removing every matching descendant across the repeated parent siblings.
func deleteBelowRepeatedSibling12714(parent *Node, keys []string, schema *schemaNode) bool {
	if len(keys) == 0 {
		return false
	}
	matched := false
	for i := len(parent.Children) - 1; i >= 0; i-- {
		child := parent.Children[i]
		if child != nil && child.IsLeaf && keysMatch(child.Keys, keys) &&
			elidedNodeIsExactlyOneStatement(child, schema) {
			parent.Children = append(parent.Children[:i], parent.Children[i+1:]...)
			matched = true
		}
	}
	keyCount := 1
	for _, child := range parent.Children {
		if child != nil && !child.IsLeaf && len(child.Keys) > keyCount &&
			child.Keys[0] == keys[0] {
			keyCount = len(child.Keys)
		}
	}
	if len(keys) == keyCount {
		containersMatched := removeAllMatchingNodes12508(&parent.Children, keys)
		return containersMatched || matched
	}
	if len(keys) < keyCount {
		return matched
	}
	rest := keys[keyCount:]
	childSchema := schemaChildFor(schema, keys[0])
	if childSchema != nil {
		keyCount, childSchema = consumeNodeKeys(keys, childSchema)
		rest = keys[keyCount:]
	}
	for _, child := range parent.Children {
		if child == nil || child.IsLeaf || !keysEqual(child.Keys, keys[:keyCount]) {
			continue
		}
		if deleteBelowRepeatedSibling12714(child, rest, childSchema) {
			matched = true
		}
	}
	return matched
}

// repeatedSiblingHasUnsafeElidedMatch12761 preflights a deep delete so an
// uneditable packed match cannot be skipped after another sibling is removed.
func repeatedSiblingHasUnsafeElidedMatch12761(parent *Node, keys []string, schema *schemaNode) bool {
	if len(keys) == 0 {
		return false
	}
	for _, child := range parent.Children {
		if child != nil && child.IsLeaf && keysMatch(child.Keys, keys) &&
			!elidedNodeIsExactlyOneStatement(child, schema) {
			return true
		}
	}
	childSchema := schemaChildFor(schema, keys[0])
	if childSchema == nil {
		return false
	}
	keyCount, childSchema := consumeNodeKeys(keys, childSchema)
	if keyCount >= len(keys) {
		return false
	}
	rest := keys[keyCount:]
	for _, child := range parent.Children {
		if child != nil && !child.IsLeaf && keysEqual(child.Keys, keys[:keyCount]) &&
			repeatedSiblingHasUnsafeElidedMatch12761(child, rest, childSchema) {
			return true
		}
	}
	return false
}

// markBelowRepeatedSiblingInactive12714 is the deactivate/activate twin of
// deleteBelowRepeatedSibling12714: same descent, marking instead of removing.
func markBelowRepeatedSiblingInactive12714(parent *Node, keys []string, inactive bool, schema *schemaNode) bool {
	if len(keys) == 0 {
		return false
	}
	matched := false
	for _, child := range parent.Children {
		if child != nil && child.IsLeaf && keysMatch(child.Keys, keys) &&
			elidedNodeIsExactlyOneStatement(child, schema) {
			child.Inactive = inactive
			matched = true
		}
	}
	keyCount := 1
	for _, child := range parent.Children {
		if child != nil && !child.IsLeaf && len(child.Keys) > keyCount &&
			child.Keys[0] == keys[0] {
			keyCount = len(child.Keys)
		}
	}
	if len(keys) == keyCount {
		containersMatched := markAllMatchingNodesInactive12508(&parent.Children, keys, inactive) > 0
		return containersMatched || matched
	}
	if len(keys) < keyCount {
		return matched
	}
	rest := keys[keyCount:]
	childSchema := schemaChildFor(schema, keys[0])
	if childSchema != nil {
		keyCount, childSchema = consumeNodeKeys(keys, childSchema)
		rest = keys[keyCount:]
	}
	for _, child := range parent.Children {
		if child == nil || child.IsLeaf || !keysEqual(child.Keys, keys[:keyCount]) {
			continue
		}
		if markBelowRepeatedSiblingInactive12714(child, rest, inactive, childSchema) {
			matched = true
		}
	}
	return matched
}

// deepRepeatedSiblingSchema12761 marks repeated containers whose editors
// must descend through nested braced children as well as direct leaves.
func deepRepeatedSiblingSchema12761(candidate *schemaNode) bool {
	if schemaForwardingOptions != nil && candidate == schemaForwardingOptions.children["sampling"] {
		return true
	}
	if schemaInterfaces == nil || schemaInterfaces.wildcard == nil {
		return false
	}
	unit := schemaInterfaces.wildcard.children["unit"]
	if unit == nil {
		return false
	}
	family := unit.children["family"]
	if family == nil || family.children["inet6"] == nil {
		return false
	}
	return candidate == family.children["inet6"].children["dhcpv6-client"]
}

// removeMultiLeafMembers implements member-specific deletion for a value-list
// multi-leaf. keyword is the leaf's first key ("protocol", "next-hop"); members
// are the trailing tokens naming individual values to drop.
//
//   - members empty  → delete the whole leaf (mirrors removeMatchingNode's
//     prefix match), so `delete ... from protocol` still clears the list.
//   - members named  → drop ONLY those values from every node whose first key
//     is keyword, reading BOTH the flat Keys[1:] shape (bracket list / flat
//     set) AND, for a plain value-list leaf, the child-node shape (hierarchical
//     block) — the #2419 dual AST shape. A node left with no values is removed
//     entirely.
//
// modifierChildren distinguishes the two node classes:
//   - false — a plain value-list leaf (children == nil, e.g. `from protocol
//     [ tcp udp icmp ]`): child nodes ARE list members and are droppable.
//   - true  — a valueList leaf that ALSO declares MODIFIER children (#3872
//     static `next-hop <gw> { interface <if> }`): the children are modifiers
//     OF the value, never members, so they are never matched against the drop
//     set. When every value on Keys[1:] is dropped, the WHOLE entry — the
//     gateway AND its interface modifier — is removed, rather than left as a
//     gateway-less next-hop container that would render Null0/blackhole.
//
// Returns an error when no named member was found anywhere (mirroring
// removeMatchingNode's not-found contract), so deleting a member that is not
// present is reported rather than silently succeeding.
func removeMultiLeafMembers(nodes *[]*Node, keyword string, members []string, modifierChildren bool, schemas ...*schemaNode) error {
	if len(members) == 0 {
		matched := false
		out := (*nodes)[:0]
		for _, n := range *nodes {
			if n != nil && len(n.Keys) > 0 && n.Keys[0] == keyword {
				matched = true
				continue
			}
			out = append(out, n)
		}
		if !matched {
			return fmt.Errorf("%w: no node matching %q", ErrPathNotFound, keyword)
		}
		*nodes = out
		return nil
	}
	var parentSchema, childSchema *schemaNode
	if len(schemas) >= 2 {
		parentSchema, childSchema = schemas[0], schemas[1]
	}
	drop := make(map[string]bool, len(members))
	for _, m := range members {
		drop[m] = true
	}
	removedAny := false
	out := (*nodes)[:0]
	for _, n := range *nodes {
		if len(n.Keys) == 0 || n.Keys[0] != keyword {
			out = append(out, n)
			continue
		}
		if !modifierChildren && hasBracedModifierChildren(n, parentSchema, childSchema) {
			matchVals := n.Keys[1:]
			if compound, vals := compoundMultiLeafValueTokens(n, parentSchema, childSchema); compound {
				matchVals = vals
			}
			hit := false
			for _, v := range matchVals {
				if drop[v] {
					hit = true
					break
				}
			}
			if hit {
				removedAny = true
				continue
			}
			out = append(out, n)
			continue
		}
		// Compound inline-modifier or sequence multi-leaf (#19251, #20118):
		// edit per atomic item span so independent members beside a `to` range,
		// trailing `except`, or SNMP `restrict` survive intact while modifiers
		// stay attached to their own value and are never orphaned. Hybrid nodes
		// carrying both flat compound keys and block children filter both halves
		// independently so neither silently wipes the other.
		if compound, items := compoundMultiLeafItems20118(n, parentSchema, childSchema); compound {
			surviving, removed := removeCompoundMultiLeafItems20118(n, items, drop)
			if removed {
				removedAny = true
			}
			if !modifierChildren && len(n.Children) > 0 {
				newChildren := n.Children[:0]
				for _, c := range n.Children {
					if len(c.Keys) >= 1 && drop[c.Keys[0]] {
						removedAny = true
						continue
					}
					newChildren = append(newChildren, c)
				}
				if surviving != nil {
					surviving.Children = newChildren
					out = append(out, surviving)
				} else if len(newChildren) > 0 {
					n.replaceKeys(append([]string(nil), n.Keys[:1]...), []bool{n.KeyQuoted(0)}, []bool{n.KeyBracketed(0)}, n.BracketedClosed)
					n.Children = newChildren
					n.IsLeaf = false
					out = append(out, n)
				}
				continue
			}
			if surviving != nil {
				out = append(out, surviving)
			}
			continue
		}
		// Flat / bracket shape: members ride on Keys[1:].
		// #6673: the surviving keys keep their AUTHORED-quote provenance, which
		// means rebuilding the mask in lockstep — a stale-length KeysQuoted
		// would silently demote the node to "provenance unknown" and re-expose
		// the fused-member read that provenance exists to close. #9881: the
		// bracket mask rebuilds in the same lockstep — without it a dropped
		// member shifts a stale true onto a surviving neighbour that was
		// never bracketed (a false strict refusal downstream).
		newKeys := append([]string(nil), n.Keys[:1]...)
		newQuoted := []bool{n.KeyQuoted(0)}
		newBracketed := []bool{n.KeyBracketed(0)}
		for i, v := range n.Keys[1:] {
			if drop[v] {
				removedAny = true
				continue
			}
			newKeys = append(newKeys, v)
			newQuoted = append(newQuoted, n.KeyQuoted(i+1))
			newBracketed = append(newBracketed, n.KeyBracketed(i+1))
		}
		if modifierChildren {
			// valueList node: children are MODIFIERS of the value, not members.
			// Drop the whole entry (gateway + interface modifier) once every
			// gateway on Keys[1:] is gone — a next-hop with no gateway is
			// meaningless and would render Null0.
			if len(newKeys) == 1 {
				continue
			}
			n.replaceKeys(newKeys, newQuoted, newBracketed, n.BracketedClosed)
			out = append(out, n)
			continue
		}
		// Block shape: one child node per member.
		newChildren := n.Children[:0]
		for _, c := range n.Children {
			if len(c.Keys) >= 1 && drop[c.Keys[0]] {
				removedAny = true
				continue
			}
			newChildren = append(newChildren, c)
		}
		// Leaf/container emptied of all members: drop it entirely.
		if len(newKeys) == 1 && len(newChildren) == 0 {
			continue
		}
		n.replaceKeys(newKeys, newQuoted, newBracketed, n.BracketedClosed)
		n.Children = newChildren
		out = append(out, n)
	}
	*nodes = out
	if !removedAny {
		return fmt.Errorf("%w: no member %q of %q",
			ErrPathNotFound, strings.Join(members, " "), keyword)
	}
	return nil
}

// isValueListMultiLeafToggleTail reports whether tail addresses a value-list
// multi-leaf (either bare or naming value members) rather than a container
// group, named client-list, or modifier child of a valueList node (#3975, #19251).
func isValueListMultiLeafToggleTail(tail []string, schema *schemaNode) bool {
	if schema == nil || len(tail) == 0 {
		return false
	}
	child := schemaChildFor(schema, tail[0])
	if child == nil || !child.multi || (child.children != nil && !child.valueList) || child.args != 1 {
		return false
	}
	// `snmp client-list <name> <prefix>...` uses Keys[1] as the named list
	// identity and Keys[2:] (or Children) as member prefixes, not as a flat
	// list of interchangeable values (#19251).
	if tail[0] == "client-list" && child.snmpClientRestrictionList {
		return false
	}
	// A path continuing into a declared modifier child of a valueList node
	// (e.g. `next-hop 10.0.0.1 interface` or `server [ 192.0.2.1 192.0.2.2 ]
	// prefer`) addresses the modifier, not a list member.
	if child.valueList && len(tail) >= 3 {
		for _, tok := range tail[2:] {
			if resolveSchemaChild(child, tok) != nil {
				return false
			}
		}
	}
	return true
}

// firstPackedSiblingIndex returns the first index j >= 2 in n.Keys that is an
// unbracketed, unquoted declared sibling keyword in parentSchema.children
// (excluding parentSchema.packedValueSibling, which is an inline option of the
// current statement rather than a separate sibling), or -1 if none exists.
func firstPackedSiblingIndex(n *Node, parentSchema *schemaNode) int {
	if n == nil || parentSchema == nil || parentSchema.children == nil || len(n.Keys) < 3 {
		return -1
	}
	for j := 2; j < len(n.Keys); j++ {
		if n.KeyBracketed(j) || n.KeyQuoted(j) {
			continue
		}
		tok := n.Keys[j]
		if parentSchema.packedValueSibling != "" && tok == parentSchema.packedValueSibling {
			continue
		}
		if parentSchema.children[tok] != nil {
			return j
		}
	}
	return -1
}

// packedMultiLeafSiblingCarry returns the full Keys of a multi-value leaf node
// that carries a packed sibling statement on the same line (e.g. `targets
// 10.0.0.1 version v2;`, `dns-server 8.8.8.8 router 10.0.1.1;`) when tail
// targets that leaf without naming the entire line (#9793, #19251).
func packedMultiLeafSiblingCarry(nodes []*Node, tail []string, schema *schemaNode) []string {
	if len(tail) == 0 || schema == nil || schema.children == nil {
		return nil
	}
	for _, n := range nodes {
		if n == nil || len(n.Keys) < 3 || n.Keys[0] != tail[0] {
			continue
		}
		sibIdx := firstPackedSiblingIndex(n, schema)
		if sibIdx < 0 {
			continue
		}
		if len(tail) == len(n.Keys) && keysEqual(n.Keys, tail) {
			continue
		}
		if len(tail) == 1 {
			return n.Keys
		}
		for _, m := range tail[1:] {
			for _, v := range n.Keys[1:sibIdx] {
				if v == m {
					return n.Keys
				}
			}
		}
	}
	return nil
}

// bracketedFirstMemberGroupCarry reports the full Keys of a node carrying a
// bracketed group at Keys[1:] when tail addresses only the first member (or a
// descendant beneath only the first member) rather than the full group. This
// complements groupCarryingLaterMember9799 for multi:true non-value-list nodes
// (such as `snmp client-list [ listA listB ]` or `next-hop [ g1 g2 ] { ... }`
// modifier paths) exempted from elidedPackedRunCarrying.
func bracketedFirstMemberGroupCarry(nodes []*Node, tail []string) []string {
	if len(tail) < 2 {
		return nil
	}
	for _, n := range nodes {
		if n == nil || len(n.Keys) < 3 || n.Keys[0] != tail[0] || n.Keys[1] != tail[1] {
			continue
		}
		if !n.KeyBracketed(1) || !n.KeyBracketed(2) {
			continue
		}
		if keysMatch(tail, n.Keys) {
			continue
		}
		return n.Keys
	}
	return nil
}

// compoundMultiLeafValueTokens reports whether a multi-value leaf node's
// Keys[1:] encode a compound statement with inline syntax modifiers or a
// packed sibling statement rather than independent list members (#19251).
// When compound is true, values returns only the non-modifier value tokens in
// Keys[1:] that may match a member-targeted toggle — bare modifier keywords
// (`except`, `restrict`, `to`, `port`, `password`, `add`/`delete`/`set`,
// inline valueList modifiers, or packed sibling tokens) are excluded so
// targeting a modifier word alone never matches the leaf.
func compoundMultiLeafValueTokens(n *Node, parentSchema, childSchema *schemaNode) (bool, []string) {
	if n == nil || childSchema == nil || len(n.Keys) < 3 {
		return false, nil
	}
	// Packed sibling statement on the same line (`targets 10.0.0.1 version v2;`).
	if sibIdx := firstPackedSiblingIndex(n, parentSchema); sibIdx >= 0 {
		return true, n.Keys[1:sibIdx]
	}
	// Compact/elided valueList leaf with inline modifier child(ren)
	// (`next-hop fe80::1 interface reth0.50;`, `server 1.1.1.1 prefer;`,
	// `interface ge-0/0/0.0 exclude;`).
	if childSchema.valueList {
		for j := 2; j < len(n.Keys); j++ {
			if !n.KeyBracketed(j) && !n.KeyQuoted(j) && resolveSchemaChild(childSchema, n.Keys[j]) != nil {
				return true, n.Keys[1:j]
			}
		}
	}
	// Destination NAT pool `address <ip> port <n>` (packedValueSibling).
	if parentSchema != nil && parentSchema.packedValueSibling != "" && childSchema.groupReplace {
		for j := 2; j < len(n.Keys); j++ {
			if !n.KeyBracketed(j) && !n.KeyQuoted(j) && n.Keys[j] == parentSchema.packedValueSibling {
				return true, n.Keys[1:j]
			}
		}
	}
	// `archive-sites <url> password <secret>`.
	if n.Keys[0] == "archive-sites" {
		for j := 2; j < len(n.Keys); j++ {
			if !n.KeyBracketed(j) && !n.KeyQuoted(j) && n.Keys[j] == "password" {
				return true, n.Keys[1:j]
			}
		}
	}
	// Routing policy `then community add|delete|set <val>`.
	if childSchema.groupReplace && n.Keys[0] == "community" && !n.KeyBracketed(1) && !n.KeyQuoted(1) {
		switch n.Keys[1] {
		case "add", "delete", "set":
			return true, n.Keys[2:]
		}
	}
	// Inline trailing modifier (`source-prefix-list PL1 except`,
	// `host-inbound-traffic system-services ssh except`, `protocols bgp except`,
	// `system-services [ all telnet except ]`).
	trailingMod := childSchema.blockChildTrailingModifier
	if trailingMod == "" && (n.Keys[0] == "system-services" || n.Keys[0] == "protocols") {
		trailingMod = "except"
	}
	if trailingMod != "" {
		hasMod := false
		for j := 2; j < len(n.Keys); j++ {
			if !n.KeyQuoted(j) && n.Keys[j] == trailingMod {
				hasMod = true
				break
			}
		}
		if hasMod {
			vals := make([]string, 0, len(n.Keys)-1)
			for j := 1; j < len(n.Keys); j++ {
				if !n.KeyQuoted(j) && n.Keys[j] == trailingMod {
					continue
				}
				vals = append(vals, n.Keys[j])
			}
			return true, vals
		}
	}
	// SNMP `clients` `restrict` modifier (`clients 10.0.0.0/8 restrict;`,
	// `clients 10.0.0.0/8 restrict 192.168.0.0/16;`, `clients [ 10.0.0.0/8 restrict ];`).
	if childSchema.snmpClientRestrictionList {
		hasRestrict := false
		for j := 2; j < len(n.Keys); j++ {
			if !n.KeyQuoted(j) && n.Keys[j] == "restrict" {
				hasRestrict = true
				break
			}
		}
		if hasRestrict {
			vals := make([]string, 0, len(n.Keys)-1)
			for j := 1; j < len(n.Keys); j++ {
				if !n.KeyQuoted(j) && n.Keys[j] == "restrict" {
					continue
				}
				vals = append(vals, n.Keys[j])
			}
			return true, vals
		}
	}
	// Inline `to` range (`destination-port 20000 to 20003`, `[ 20000 to 20003 ]`,
	// `80 20000 to 20003`, `inet6 source-port-except`, `proxy-arp`/`proxy-ndp`
	// `address A to B`, NAT pool `address A to B`).
	if childSchema.groupReplace || n.Keys[0] == "address" || strings.Contains(n.Keys[0], "port") {
		hasTo := false
		for j := 2; j < len(n.Keys)-1; j++ {
			if !n.KeyQuoted(j) && n.Keys[j] == "to" {
				hasTo = true
				break
			}
		}
		if hasTo {
			vals := make([]string, 0, len(n.Keys)-1)
			for j := 1; j < len(n.Keys); j++ {
				if !n.KeyQuoted(j) && n.Keys[j] == "to" {
					continue
				}
				vals = append(vals, n.Keys[j])
			}
			return true, vals
		}
	}
	return false, nil
}

// markMultiLeafMembersInactive is the deactivate/activate counterpart of
// removeMultiLeafMembers for a value-list multi-leaf (#3975, #19251). keyword
// is the leaf's first key ("source-address", "protocol", "system-services",
// "next-hop"); members are the trailing tokens.
//
//   - members empty  → toggle every matching leaf node for keyword so
//     `deactivate ... protocol` / `activate ... protocol` applies cleanly even
//     after an earlier per-member split produced sibling leaves.
//   - members named  → for every node whose first key is keyword:
//   - When ALL flat/bracket values on Keys[1:] match (including single-value
//     leaves and whole-list display-set replay `deactivate ... protocol tcp
//     udp icmp`, #3975) or the node already carries the requested Inactive
//     state, toggle/keep the node in place.
//   - When a PROPER SUBSET of Keys[1:] matches with a state change (#19251),
//     split Keys[1:] into maximal contiguous runs by resulting Inactive
//     state so ONLY the named members toggle while untouched members stay
//     active/inactive and keep their original ordering and quote/bracket
//     provenance. This prevents a single-member deactivate on
//     `source-address [ A B ]` from deactivating the whole leaf and widening
//     filter/policy/NAT matches to `any`.
//   - For a plain value-list leaf (modifierChildren == false), ALSO toggle
//     any named block-shape child nodes (pushing a parent Inactive marker
//     down onto untouched siblings when re-activating a subset, and splitting
//     hybrid flat+block nodes into independent flat and block halves so one
//     half never over-toggles the other).
//
// Returns an error when no named member was found anywhere, mirroring
// removeMultiLeafMembers' not-found contract.
func markMultiLeafMembersInactive(nodes *[]*Node, keyword string, members []string, parentSchema, childSchema *schemaNode, inactive bool) error {
	if len(members) == 0 {
		matched := false
		for _, n := range *nodes {
			if n != nil && len(n.Keys) > 0 && n.Keys[0] == keyword {
				n.Inactive = inactive
				matched = true
			}
		}
		if !matched {
			return fmt.Errorf("path not found: no node matching %q", keyword)
		}
		return nil
	}
	target := make(map[string]bool, len(members))
	for _, m := range members {
		target[m] = true
	}
	modifierChildren := childSchema != nil && childSchema.valueList
	matched := false
	out := make([]*Node, 0, len(*nodes))
	for _, n := range *nodes {
		if n == nil || len(n.Keys) == 0 || n.Keys[0] != keyword {
			out = append(out, n)
			continue
		}
		// Braced modifier children attached to a plain multi-value leaf's key
		// (e.g. `system-services ssh { except; }`, `source-prefix-list PL1 {
		// except; }`, `destination-port 20000 { to 20003; }`, `archive-sites
		// "sftp://..." { password "..."; }`, `clients 10.0.0.0/8 { restrict; }`,
		// DNAT `address 10.0.0.1 { port 8080; }`): treat as an atomic compound
		// entry — toggle whole in place and never split Children away from Keys.
		bracedMod := !modifierChildren && hasBracedModifierChildren(n, parentSchema, childSchema)
		if bracedMod {
			matchVals := n.Keys[1:]
			if compound, vals := compoundMultiLeafValueTokens(n, parentSchema, childSchema); compound {
				matchVals = vals
			}
			for _, v := range matchVals {
				if target[v] {
					n.Inactive = inactive
					matched = true
					break
				}
			}
			out = append(out, n)
			continue
		}
		// Hybrid plain multi-value node carrying BOTH flat Keys[1:] and
		// block-shape Children: handle both halves independently so toggling a
		// flat member never toggles untouched block children and toggling a
		// block child on an inactive node never activates untouched flat keys.
		if len(n.Keys) > 1 && !modifierChildren && len(n.Children) > 0 {
			compound, compoundItems := compoundMultiLeafItems20118(n, parentSchema, childSchema)
			flatMatchCount := 0
			if compound {
				for _, it := range compoundItems {
					if it.matches(target) {
						flatMatchCount++
					}
				}
			} else {
				for _, v := range n.Keys[1:] {
					if target[v] {
						flatMatchCount++
					}
				}
			}
			childMatch := multiLeafHasMatchingBlockChild(n, target)
			if flatMatchCount == 0 && !childMatch {
				out = append(out, n)
				continue
			}
			matched = true
			// Emit the flat half as leaf node(s), splitting if partial & changed.
			if compound && flatMatchCount > 0 {
				runs, _ := splitCompoundMultiLeafByInactive20118(n, compoundItems, target, inactive, true)
				out = append(out, runs...)
			} else if flatMatchCount == 0 || flatMatchCount == len(n.Keys)-1 || n.Inactive == inactive {
				flatInactive := n.Inactive
				if flatMatchCount > 0 {
					flatInactive = inactive
				}
				flatNode := &Node{
					IsLeaf:              true,
					Inactive:            flatInactive,
					Annotation:          n.Annotation,
					InheritedFrom:       n.InheritedFrom,
					fromGroups:          append([]string(nil), n.fromGroups...),
					packedTailSite18771: n.packedTailSite18771,
					Line:                n.Line,
					Column:              n.Column,
				}
				flatNode.replaceKeys(n.Keys, keyMask(n.KeysQuoted, len(n.Keys)), keyMask(n.KeysBracketed, len(n.Keys)), n.BracketedClosed)
				out = append(out, flatNode)
			} else {
				out = append(out, splitMultiLeafByInactive(n, target, inactive, false)...)
			}
			// Emit the block half carrying Children and apply child toggle.
			block := &Node{
				Keys:          []string{n.Keys[0]},
				Children:      n.Children,
				IsLeaf:        false,
				Inactive:      n.Inactive,
				InheritedFrom: n.InheritedFrom,
				fromGroups:    append([]string(nil), n.fromGroups...),
				Line:          n.Line,
				Column:        n.Column,
			}
			if n.KeysHaveQuoteProvenance() {
				block.setKeysQuoted([]bool{n.KeyQuoted(0)})
			}
			if len(n.KeysBracketed) == len(n.Keys) {
				block.setKeysBracketed([]bool{n.KeyBracketed(0)}, n.BracketedClosed)
			}
			toggleMultiLeafBlockChildren(block, target, inactive)
			out = append(out, block)
			continue
		}

		// Flat / bracket shape: members ride on Keys[1:].
		if len(n.Keys) > 1 {
			if compound, items := compoundMultiLeafItems20118(n, parentSchema, childSchema); compound {
				if runs, hit := splitCompoundMultiLeafByInactive20118(n, items, target, inactive, false); hit {
					matched = true
					out = append(out, runs...)
					continue
				}
				out = append(out, n)
				continue
			}

			matchCount := 0
			for _, v := range n.Keys[1:] {
				if target[v] {
					matchCount++
				}
			}
			if matchCount > 0 {
				matched = true
				if matchCount == len(n.Keys)-1 || n.Inactive == inactive {
					n.Inactive = inactive
					out = append(out, n)
					continue
				}
				out = append(out, splitMultiLeafByInactive(n, target, inactive, modifierChildren)...)
				continue
			}
		}
		if !modifierChildren && len(n.Children) > 0 {
			if toggleMultiLeafBlockChildren(n, target, inactive) {
				matched = true
			}
		}
		out = append(out, n)
	}
	if !matched {
		return fmt.Errorf("path not found: no member %q of %q",
			strings.Join(members, " "), keyword)
	}
	*nodes = out
	return nil
}

// hasBracedModifierChildren reports whether a plain multi-value node carrying
// Keys[1:] and Children holds braced modifier children attached to its key(s)
// (such as `system-services ssh { except; }`, `source-prefix-list PL1 {
// except; }`, `clients 10.0.0.0/8 { restrict; }`, `destination-port 20000 {
// to 20003; }`, `archive-sites "sftp://..." { password "..."; }`, or DNAT
// `address 10.0.0.1 { port 8080; }`) rather than independent block-shape
// list members (#19251). Such nodes are atomic and must never split their
// modifier block away from their key.
func hasBracedModifierChildren(n *Node, parentSchema, childSchema *schemaNode) bool {
	if n == nil || childSchema == nil || len(n.Keys) < 2 || len(n.Children) == 0 {
		return false
	}
	trailingMod := childSchema.blockChildTrailingModifier
	if trailingMod == "" && (n.Keys[0] == "system-services" || n.Keys[0] == "protocols") {
		trailingMod = "except"
	}
	allowsTo := childSchema.groupReplace || n.Keys[0] == "address" || strings.Contains(n.Keys[0], "port")
	packedSib := ""
	if parentSchema != nil && childSchema.groupReplace {
		packedSib = parentSchema.packedValueSibling
	}
	for _, c := range n.Children {
		if c == nil || len(c.Keys) == 0 {
			continue
		}
		k := c.Keys[0]
		if trailingMod != "" && k == trailingMod {
			return true
		}
		if childSchema.snmpClientRestrictionList && k == "restrict" {
			return true
		}
		if allowsTo && k == "to" {
			return true
		}
		if n.Keys[0] == "archive-sites" && k == "password" {
			return true
		}
		if packedSib != "" && k == packedSib {
			return true
		}
	}
	return false
}

func multiLeafHasMatchingBlockChild(n *Node, target map[string]bool) bool {
	for _, c := range n.Children {
		if c != nil && len(c.Keys) >= 1 && target[c.Keys[0]] {
			return true
		}
	}
	return false
}

// splitMultiLeafByInactive splits a flat/bracket multi-value leaf node whose
// Keys[1:] partially match target into maximal contiguous runs by resulting
// Inactive state, preserving original member order and per-key quote/bracket
// provenance in lockstep (#19251).
func splitMultiLeafByInactive(n *Node, target map[string]bool, inactive, modifierChildren bool) []*Node {
	hasQuoted := n.KeysHaveQuoteProvenance()
	hasBracketed := len(n.KeysBracketed) == len(n.Keys)
	var runs []*Node
	for start := 1; start < len(n.Keys); {
		wantInactive := n.Inactive
		if target[n.Keys[start]] {
			wantInactive = inactive
		}
		end := start + 1
		for end < len(n.Keys) {
			nextInactive := n.Inactive
			if target[n.Keys[end]] {
				nextInactive = inactive
			}
			if nextInactive != wantInactive {
				break
			}
			end++
		}
		runLen := 1 + (end - start)
		runKeys := make([]string, 0, runLen)
		runKeys = append(runKeys, n.Keys[0])
		runKeys = append(runKeys, n.Keys[start:end]...)

		var runQuoted []bool
		if hasQuoted {
			runQuoted = make([]bool, 0, runLen)
			runQuoted = append(runQuoted, n.KeyQuoted(0))
			for j := start; j < end; j++ {
				runQuoted = append(runQuoted, n.KeyQuoted(j))
			}
		}
		var runBracketed []bool
		if hasBracketed {
			runBracketed = make([]bool, 0, runLen)
			runBracketed = append(runBracketed, n.KeyBracketed(0))
			for j := start; j < end; j++ {
				runBracketed = append(runBracketed, n.KeyBracketed(j))
			}
		}

		node := &Node{
			IsLeaf:              n.IsLeaf,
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
		if modifierChildren && len(n.Children) > 0 {
			node.Children = cloneNodes(n.Children)
			node.IsLeaf = false
		} else if !modifierChildren && len(n.Children) > 0 {
			node.IsLeaf = true
		}
		node.replaceKeys(runKeys, runQuoted, runBracketed, n.BracketedClosed)
		runs = append(runs, node)
		start = end
	}
	return runs
}

// toggleMultiLeafBlockChildren toggles named block-shape child members of a
// plain multi-value leaf. When the block container itself is inactive and a
// subset of its children is activated, the parent Inactive marker is pushed
// down onto every non-targeted child so only the named children become active.
func toggleMultiLeafBlockChildren(n *Node, target map[string]bool, inactive bool) bool {
	matched := false
	for _, c := range n.Children {
		if c != nil && len(c.Keys) >= 1 && target[c.Keys[0]] {
			matched = true
			break
		}
	}
	if !matched {
		return false
	}
	if n.Inactive && !inactive {
		n.Inactive = false
		for _, c := range n.Children {
			if c == nil {
				continue
			}
			if len(c.Keys) >= 1 && target[c.Keys[0]] {
				c.Inactive = false
			} else {
				c.Inactive = true
			}
		}
		return true
	}
	for _, c := range n.Children {
		if c != nil && len(c.Keys) >= 1 && target[c.Keys[0]] {
			c.Inactive = inactive
		}
	}
	return true
}

// keysMatch returns true if nodeKeys starts with all elements of targetKeys.
// This allows "delete ... address srv1" to match a leaf ["address", "srv1", "10.0.1.0/32"].
func keysMatch(nodeKeys, targetKeys []string) bool {
	if len(targetKeys) > len(nodeKeys) {
		return false
	}
	for i, tk := range targetKeys {
		if nodeKeys[i] != tk {
			return false
		}
	}
	return true
}
