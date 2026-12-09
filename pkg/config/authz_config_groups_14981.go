package config

import (
	"fmt"
	"strconv"
	"strings"
)

// authorizeExpandedCredentialDiff16080 is the #16080 leg of expanded-tree
// adjudication, scoped to credential-touching diffs: for a class fenced
// by the surcharge (PermConfig without PermAll, no regex restriction),
// only diff lines whose resolved path touches a credential fence are
// adjudicated through AuthorizeConfigMutation. Group-definition spellings
// are skipped because expansion materializes applied bodies at the apply
// site.
func authorizeExpandedCredentialDiff16080(cfg *Config, class string, lines []string, activeSet map[canonicalCommitLineKey17830]bool) error {
	for _, line := range lines {
		if activeSet[canonicalCommitLineIdentity17830(line)] {
			continue
		}
		if expandedLineIsGroupDefinition14981(line) {
			continue
		}
		parts, quoted, _ := lexConfigMutationLineStrict15167(line)
		paths, gated := configMutationPaths(nil, parts, quoted)
		if !gated {
			continue
		}
		touches := false
		for _, p := range paths {
			if CredentialPathTouches16080(p) {
				touches = true
				break
			}
		}
		// #19258: a group wildcard (e.g. `<change-*> { commands ... }`) can
		// materialize an embedded `change-configuration commands` payload only
		// after group expansion. Route expanded payloads through
		// AuthorizeConfigMutation so authorizeEmbeddedChangeConfig9939 checks
		// every inner command against the #16080/#19258 surcharge too.
		if !touches && len(embeddedChangeConfigCommands9939(parts, quoted)) > 0 {
			touches = true
		}
		if !touches {
			continue
		}
		if err := AuthorizeConfigMutation(cfg, class, nil, line); err != nil {
			return err
		}
	}
	return nil
}

// canonicalCommitLineKey17830 is the structured identity used for commit
// diff membership: mutation verb, canonical lexed tokens, and the annotation
// payload when the verb is annotate. Length-prefixing keeps token boundaries
// unambiguous without relying on display quotes or bracket formatting.
type canonicalCommitLineKey17830 struct {
	verb       string
	tokens     string
	annotation string
	opaque     string // Opaque fallback for unchanged lines that cannot be lexed.
}

// canonicalCommitLineIdentity17830 lexes one rendered set-form line and
// returns its canonical identity. Annotation payload is retained because
// annotations are independently authorized mutations, not just paths.
// Unlexable or unsupported lines use exact-text fallback only for no-op
// membership; removal path adjudication still fails closed for a changed one.
func canonicalCommitLineIdentity17830(line string) canonicalCommitLineKey17830 {
	parts, quoted, lexOK := lexConfigMutationLineStrict15167(line)
	if !lexOK || len(parts) < 2 {
		return canonicalCommitLineKey17830{opaque: line}
	}
	verb := parts[0]
	path := parts[1:]
	annotation := ""
	switch verb {
	case "set", "deactivate", "activate":
	case "annotate":
		var ok bool
		path, annotation, ok = splitAnnotateTokens(parts, quoted)
		if !ok {
			return canonicalCommitLineKey17830{opaque: line}
		}
	default:
		return canonicalCommitLineKey17830{opaque: line}
	}
	var tokenSequence strings.Builder
	for _, token := range path {
		tokenSequence.WriteString(strconv.Itoa(len(token)))
		tokenSequence.WriteByte(':')
		tokenSequence.WriteString(token)
	}
	return canonicalCommitLineKey17830{
		verb:       verb,
		tokens:     tokenSequence.String(),
		annotation: annotation,
	}
}

func canonicalCommitSet17830(lines map[string]bool) map[canonicalCommitLineKey17830]bool {
	set := make(map[canonicalCommitLineKey17830]bool, len(lines))
	for line := range lines {
		set[canonicalCommitLineIdentity17830(line)] = true
	}
	return set
}

func canonicalCommitSetsContain17830(canonical map[canonicalCommitLineKey17830]bool, line string) bool {
	return canonical[canonicalCommitLineIdentity17830(line)]
}

// #14981: `groups` / `apply-groups` inheritance bypassed deny-configuration
// in Set, Load, and Commit.
//
// The per-line gates adjudicated the literal spelling the caller typed:
// `set groups G system root-authentication …` was judged as a path under
// `groups`, and `set apply-groups G` as a path under `apply-groups`. Neither
// string is the configuration that takes effect; group expansion at compile
// time materializes the group's body at the apply site (including <*>
// wildcard fan-out, nested groups, and ${node} selection), so a class denied
// `system root-authentication` could plant that exact leaf inside a group,
// apply the group, and commit it on every surface. Load had the same hole in
// hierarchical and flat form, and Commit had it transitively: its
// long-standing justification ("every path in the candidate was adjudicated
// when it was written") was false for inherited paths, which were never
// written as adjudicated lines at all.
//
// The fix adjudicates the EFFECTIVE (group-expanded) paths in addition to
// the literal line. The helpers below are the one mechanism every surface
// shares, beside the existing AuthorizeConfigMutation decision:
//
//   - ExpandedMutationLines renders a candidate tree (or a load body parsed
//     into one) with groups expanded, as the flat set lines the compiler
//     will act on. Expansion failures fail closed: an unexpandable body
//     cannot be adjudicated, so it must not be allowed through as zero
//     mutations.
//   - AuthorizeExpandedTree adjudicates every expanded line for a class.
//   - AuthorizeConfigMutationExpanded / AuthorizeConfigLoad (existing) route
//     single lines and load bodies through it whenever the literal spelling
//     involves `groups` or `apply-groups`.
//
// Scoping the extra work to lines that mention groups/apply-groups keeps
// the common path byte-identical: a mutation that cannot create or trigger
// inheritance is adjudicated exactly as before.

// treeHasGroupStanzas14981 reports whether a tree carries any `groups` or
// `apply-groups` statement the expansion could act on. It scans key
// positions, not only statement heads, because a packed leaf
// (`set groups G system host-name x`) carries the keyword in its Keys.
func treeHasGroupStanzas14981(t *ConfigTree) bool {
	if t == nil {
		return false
	}
	var walk func(nodes []*Node) bool
	walk = func(nodes []*Node) bool {
		for _, n := range nodes {
			if n == nil {
				continue
			}
			for _, k := range n.Keys {
				if k == "groups" || k == "apply-groups" {
					return true
				}
			}
			if walk(n.Children) {
				return true
			}
		}
		return false
	}
	return walk(t.Children)
}

// treeHasInterfaceRangeStanzas19259 reports whether a tree carries any
// top-level `interfaces interface-range` stanza (hierarchical, flat-set, or
// brace-elided `interfaces interface-range ...`) that expandInterfaceRanges
// will expand. Ranges authored inside `groups` are already caught by
// treeHasGroupStanzas14981.
func treeHasInterfaceRangeStanzas19259(t *ConfigTree) bool {
	if t == nil {
		return false
	}
	for _, n := range t.Children {
		if n == nil || n.Name() != "interfaces" {
			continue
		}
		for _, k := range n.Keys[1:] {
			if k == "interface-range" {
				return true
			}
		}
		for _, c := range n.Children {
			if c != nil && c.Name() == "interface-range" {
				return true
			}
		}
	}
	return false
}

// isEmptyUnannotatedInterfacesNode19259 reports whether n is a bare,
// unannotated top-level `interfaces {}` container with no children.
func isEmptyUnannotatedInterfacesNode19259(n *Node) bool {
	return n != nil && !n.IsLeaf && len(n.Keys) == 1 && n.Keys[0] == "interfaces" &&
		len(n.Children) == 0 && n.Annotation == ""
}

// pruneEmptyUnannotatedInterfaces19259 removes top-level unannotated
// `interfaces {}` containers whose children were all stripped during
// inactive-pruning or interface-range expansion. Running symmetrically across
// plain, node-view, and WithoutInactive renders prevents phantom bare
// `set interfaces` diffs when an inactive child or member-only range comes or
// goes, while preserving annotated `interfaces` blocks (#19259).
func pruneEmptyUnannotatedInterfaces19259(t *ConfigTree) {
	if t == nil {
		return
	}
	kept := t.Children[:0]
	for _, n := range t.Children {
		if isEmptyUnannotatedInterfacesNode19259(n) {
			continue
		}
		kept = append(kept, n)
	}
	t.Children = kept
}

// formatActiveEffectiveSetLines19259 renders the effective (inactive-pruned)
// set lines of t without mutating t, symmetrically skipping unannotated empty
// `interfaces {}` containers whose children were all inactive (#19259), while
// enforcing the flat-set lowering budget (#19328).
func formatActiveEffectiveSetLines19259(t *ConfigTree) ([]string, error) {
	if t == nil {
		return nil, nil
	}
	activeTree := t.WithoutInactive()
	kept := make([]*Node, 0, len(activeTree.Children))
	for _, n := range activeTree.Children {
		if isEmptyUnannotatedInterfacesNode19259(n) {
			continue
		}
		kept = append(kept, n)
	}
	if len(kept) == 0 {
		return nil, nil
	}
	filtered := ConfigTree{Children: kept}
	return filtered.FormatSetLinesBounded(nil, MaxFormatSetBytes, MaxFormatSetLines)
}

func expandInterfaceRangesForAuthz19259(t *ConfigTree) error {
	if _, err := expandInterfaceRanges(t); err != nil {
		return err
	}
	pruneEmptyUnannotatedInterfaces19259(t)
	return nil
}

// ExpandedMutationLines returns the effective set lines a tree produces
// once groups and interfaces interface-range stanzas are expanded (both
// ${node} views for cluster configs, in compiler order: compact
// normalization, group expansion, then interface-range expansion — #14981,
// #19259), or an error when expansion fails. Callers adjudicating for
// authorization MUST refuse on that error: adjudicating an unexpandable
// tree as zero mutations is a fail-open. The one non-fatal plain-view
// failure is the ${node} trigger (#16428): `apply-groups "${node}"` always
// errors without vars by construction, while the node0/node1 views resolve
// it — see isNodeVarPlainFailure16428. Any other plain-view failure
// (undefined group, cycle, group budget, or interface-range expansion
// budget) stays fatal.
//
// The tree is cloned (with inactive subtrees stripped, mirroring the
// compiler) before expansion, so the caller's tree is never mutated.
func ExpandedMutationLines(t *ConfigTree) ([]string, error) {
	hasGroups := treeHasGroupStanzas14981(t)
	hasRanges := treeHasInterfaceRangeStanzas19259(t)
	if t == nil || (!hasGroups && !hasRanges) {
		return nil, nil
	}
	var lines []string
	seen := make(map[string]bool)
	var nodeLines []string
	var anyNodeOK bool
	if hasGroups {
		// Collect the node views first so a plain-view failure can be
		// classified with them in hand (#16428). Each view uses a fresh
		// clone, so a failed plain expansion never poisons the node views.
		var rangeErr error
		nodeLines, anyNodeOK, rangeErr = expandedNodeViewLines16428(t)
		if rangeErr != nil {
			return nil, rangeErr
		}
	}
	plainClone := t.cloneForExpansion()
	normalizeCompactStanzas(plainClone)
	if hasGroups {
		if err := plainClone.ExpandGroups(); err != nil {
			// #16428: the plain view fails only because "${node}" has no
			// no-vars resolution — the canonical cluster idiom. That is not
			// a failure of the authored inheritance: the node0/node1 views
			// resolve it and adjudicate every effective path (the generic
			// compile reaches the same conclusion via the #15031 node0
			// fallback). Any other plain-view failure (undefined group,
			// cycle, budget) stays fatal: the authored inheritance itself
			// cannot be resolved.
			if isNodeVarPlainFailure16428(t, err) && anyNodeOK {
				return nodeLines, nil
			}
			return nil, err
		}
	}
	// #19259: run expandInterfaceRanges AFTER ExpandGroups (matching
	// compiler_prewalk.go:228) so both direct and group-inherited
	// `interfaces interface-range` stanzas materialize their member
	// interface statements before authorization.
	if err := expandInterfaceRangesForAuthz19259(plainClone); err != nil {
		return nil, err
	}
	plainLines, err := plainClone.FormatSetLinesBounded(nil, MaxFormatSetBytes, MaxFormatSetLines)
	if err != nil {
		return nil, err
	}
	for _, line := range plainLines {
		if line == "" || seen[line] {
			continue
		}
		seen[line] = true
		lines = append(lines, line)
	}
	for _, line := range nodeLines {
		if seen[line] {
			continue
		}
		seen[line] = true
		lines = append(lines, line)
	}
	return lines, nil
}

// isNodeVarPlainFailure16428 reports whether err is the plain-view
// `undefined group "${node}"` failure — the only plain-view error
// the ${node} idiom produces by construction. It mirrors the trigger
// ExpandGroupsNodeFallback15031 probes for (#15031), plus the
// has-${node} guard that helper applies: without a ${node} apply-groups
// reference, a look-alike error must stay fatal (fail closed).
func isNodeVarPlainFailure16428(t *ConfigTree, err error) bool {
	if err == nil || !strings.Contains(err.Error(), `undefined group "${node}"`) {
		return false
	}
	if t == nil {
		return false
	}
	return treeHasNodeVarApplyGroups15031(t.Children)
}

// expandedNodeViewLines16428 renders the node0/node1 views of t (groups
// expanded, then interface-ranges expanded — #16428, #19259). A node view
// that references an undefined node group errors exactly as the node-aware
// compile does; that view contributes nothing on this node, but the other
// view still adjudicates. An interface-range expansion error (budget
// exceeded) is returned immediately so callers fail closed. anyOK reports
// whether at least one node view expanded cleanly.
func expandedNodeViewLines16428(t *ConfigTree) (lines []string, anyOK bool, rangeErr error) {
	seen := make(map[string]bool)
	for _, vars := range []map[string]string{{"node": "node0"}, {"node": "node1"}} {
		clone := t.cloneForExpansion()
		normalizeCompactStanzas(clone)
		if err := clone.ExpandGroupsWithVars(vars); err != nil {
			continue
		}
		if err := expandInterfaceRangesForAuthz19259(clone); err != nil {
			return nil, false, err
		}
		anyOK = true
		viewLines, err := clone.FormatSetLinesBounded(nil, MaxFormatSetBytes, MaxFormatSetLines)
		if err != nil {
			return nil, false, err
		}
		for _, line := range viewLines {
			if line == "" || seen[line] {
				continue
			}
			seen[line] = true
			lines = append(lines, line)
		}
	}
	return lines, anyOK, nil
}

// denyConfigurationMatches14981 reports whether the class's deny pattern
// matches path (POSIX, unanchored — the matcher's own semantics), used to
// decide whether a `groups …` definition spelling is itself a denied
// mutation path. The deny rule here is the operator-authored pattern, not
// a substring guess.
func denyConfigurationMatches14981(cfg *Config, class, path string) bool {
	rules, ok, err := ConfigurationLoginRegexesFor(cfg, class)
	if err != nil || !ok {
		return false
	}
	return !rules.Evaluate(path).Allowed
}

// authorizeConfigLoadExpansion14981 adjudicates the expanded paths a load body
// produces, both in isolation and (when candidate != nil) merged/replayed onto
// a clone of candidate so multi-step loads or loads deleting a member override
// against a pre-existing interface-range or group are adjudicated immediately
// (#14981, #19259).
func authorizeConfigLoadExpansion14981(cfg *Config, class string, candidate *ConfigTree, content string) error {
	flat, uncommented, err := ClassifyLoadContent(content)
	if err != nil {
		return fmt.Errorf("permission denied: login class %q restricts configuration paths, and "+
			"the load content cannot be classified for group adjudication: %w", class, err)
	}
	replayFlat := func(target *ConfigTree, lines []string) {
		for _, raw := range lines {
			line := strings.TrimSpace(raw)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			if !IsFlatLoadLine(line) {
				continue
			}
			// Replay through the same edit-line semantics the store uses:
			// a set/delete/deactivate/activate line mutates the tree the
			// expansion will read. Parse errors are the store's to report;
			// a line that cannot be replayed contributes nothing here and
			// the store refuses the load.
			if strings.HasPrefix(line, "annotate ") {
				if path, comment, ok := ParseAnnotateCommand(line); ok {
					_ = target.AnnotatePath(path, comment)
				}
				continue
			}
			verb, path, quoted, grouped, closed, perr := ParseSetVerbGroupedClosed(line)
			if perr != nil {
				continue
			}
			switch verb {
			case "delete":
				_ = target.DeletePathGrouped(path, grouped)
			case "deactivate":
				_ = target.DeactivatePathGrouped(path, grouped)
			case "activate":
				_ = target.ActivatePathGrouped(path, grouped)
			default:
				_ = target.SetPathQuotedGrouped(path, quoted, grouped, closed)
			}
		}
	}
	var bodyTree *ConfigTree
	var hierParsed *ConfigTree
	if flat {
		bodyTree = &ConfigTree{}
		replayFlat(bodyTree, strings.Split(uncommented, "\n"))
	} else {
		// Mirror Store.LoadMerge: parse raw content so /* ... */ annotations
		// survive into FormatSetForLoadMerge.
		parsed, _ := NewParser(content).Parse()
		if parsed == nil {
			return nil
		}
		hierParsed = parsed
		bodyTree = parsed
	}
	if err := AuthorizeExpandedTree(cfg, class, bodyTree); err != nil {
		return err
	}
	if candidate == nil {
		return nil
	}
	after := candidate.Clone()
	if flat {
		replayFlat(after, strings.Split(uncommented, "\n"))
	} else if hierParsed != nil {
		// Mirror Store.LoadMergeAsPlantClass: lower hierarchical body via
		// bounded FormatSetLinesForLoadMergeBounded and replay onto the cloned
		// candidate (#19328).
		mergeLines, merr := hierParsed.FormatSetLinesForLoadMergeBounded(MaxFormatSetBytes, MaxFormatSetLines)
		if merr != nil {
			return fmt.Errorf("permission denied: login class %q restricts configuration paths, and "+
				"the load content cannot be lowered for group adjudication: %w", class, merr)
		}
		replayFlat(after, mergeLines)
	}
	return AuthorizeExpandedCandidate(cfg, class, after, candidate)
}

// AuthorizeExpandedTree adjudicates every group- and interface-range-expanded
// line of tree against class's *-configuration regexes and #16080 surcharge.
func AuthorizeExpandedTree(cfg *Config, class string, tree *ConfigTree) error {
	return AuthorizeExpandedCandidate(cfg, class, tree, nil)
}

// AuthorizeExpandedCandidate adjudicates a candidate's group- and
// interface-range-expanded lines for a commit by class, considering only lines
// that differ from the active tree (#14981, #19259). Both trees are expanded
// at most once and reused across the addition and removal legs.
//
// #16784: the candidate − active direction alone prices only config that EXISTS
// after the change, so a commit that REMOVES a denied path (directly, through
// an ancestor, by deleting an apply-groups linker, or by deleting/shrinking an
// interface-range) sailed through. The active − candidate removal difference
// is priced for EVERY tree here on both literal authored lines (catching
// literal deletions, deactivate-marker removals, and annotation changes) and
// effective-active lines (WithoutInactive ∪ ExpandedMutationLines, so an
// inactive: leaf in candidate can never mask removal of an active expanded
// statement, and an inactive: leaf in active can never mask addition of an
// active expanded statement).
func AuthorizeExpandedCandidate(cfg *Config, class string, candidate, active *ConfigTree) error {
	if class == "" || candidate == nil {
		return nil
	}
	rules, restricted, err := ConfigurationLoginRegexesFor(cfg, class)
	if err != nil {
		return fmt.Errorf("permission denied: login class %q has an invalid configuration regex: %w", class, err)
	}
	fenced16080, ferr := CredentialSurchargeCheck16080(cfg, class)
	if ferr != nil {
		return ferr
	}
	if !restricted && !fenced16080 {
		return nil
	}
	candExpanded, candErr := ExpandedMutationLines(candidate)
	if candErr != nil {
		return fmt.Errorf("permission denied: login class %q restricts configuration paths, and "+
			"the group/interface-range expansion cannot be resolved for adjudication: %w", class, candErr)
	}
	var activeExpanded []string
	var activeErr error
	if active != nil {
		activeExpanded, activeErr = ExpandedMutationLines(active)
	}
	if err := authorizeExpandedLines19259(cfg, class, restricted, fenced16080, candExpanded, active, activeExpanded, activeErr); err != nil {
		return err
	}
	if active == nil {
		return nil
	}
	if activeErr != nil {
		return fmt.Errorf("permission denied: login class %q restricts configuration paths, and "+
			"the active tree cannot be rendered for removal adjudication: %w", class, activeErr)
	}
	return authorizeRemovedLinesWithExpanded19259(cfg, class, rules, restricted, fenced16080, candidate, candExpanded, active, activeExpanded)
}

// adjudicateRemovedLine19259 prices one line present in active and absent from
// candidate against the #16080/#19258 surcharge and *-configuration regexes.
func adjudicateRemovedLine19259(cfg *Config, class string, rules CompiledLoginRegexes, restricted, fenced16080 bool, line string) error {
	if expandedLineIsGroupDefinition14981(line) {
		return nil
	}
	pathTokens, lexOK := canonicalConfigPathTokens17830(line)
	if !lexOK {
		return fmt.Errorf("permission denied: login class %q restricts configuration paths, and "+
			"a removed path cannot be lexed for adjudication (#17830)", class)
	}
	path := strings.Join(pathTokens, " ")
	if path == "" {
		return nil
	}
	if fenced16080 {
		// Surcharged class (#16080/#19258): credential/archival/ssh-known-hosts
		// removals must be refused even when the class also carries
		// *-configuration regexes that would otherwise allow the path.
		parts, quoted, _ := lexConfigMutationLineStrict15167(line)
		paths, gated := configMutationPaths(nil, parts, quoted)
		if gated {
			for _, p := range paths {
				if CredentialPathTouches16080(p) {
					if err := AuthorizeConfigMutation(cfg, class, nil, line); err != nil {
						return err
					}
					break
				}
			}
		}
	}
	if !restricted {
		return nil
	}
	if decision := rules.Evaluate(path); !decision.Allowed {
		return fmt.Errorf("permission denied: login class %q denies mutation under %q (%s); "+
			"the commit removes that configuration (#16784)",
			class, configAuditRoot(path), decision.Reason)
	}
	return nil
}

// authorizeRemovedLinesWithExpanded19259 prices the active − candidate removal
// difference (#16784, #17830, #19259) on BOTH:
//  1. literal authored lines (active.FormatSet − candidate.FormatSet), so
//     deleting an inactive leaf, removing a `deactivate` marker, or altering
//     an annotation on a denied path is caught; and
//  2. effective-active lines (WithoutInactive ∪ ExpandedMutationLines), so an
//     `inactive:` leaf in candidate can never mask the removal of an active
//     group- or interface-range-expanded statement.
func authorizeRemovedLinesWithExpanded19259(
	cfg *Config,
	class string,
	rules CompiledLoginRegexes,
	restricted, fenced16080 bool,
	candidate *ConfigTree,
	candExpanded []string,
	active *ConfigTree,
	activeExpanded []string,
) error {
	// Leg 1: literal authored line removals.
	candLiteral, err := literalSetLines19259(candidate)
	if err != nil {
		return fmt.Errorf("permission denied: login class %q restricts configuration paths, and "+
			"the candidate tree cannot be rendered for removal adjudication: %w", class, err)
	}
	activeLiteral, err := literalSetLines19259(active)
	if err != nil {
		return fmt.Errorf("permission denied: login class %q restricts configuration paths, and "+
			"the active tree cannot be rendered for removal adjudication: %w", class, err)
	}
	candLiteralSet := canonicalCommitSet17830(candLiteral)
	for line := range activeLiteral {
		if canonicalCommitSetsContain17830(candLiteralSet, line) {
			continue
		}
		if err := adjudicateRemovedLine19259(cfg, class, rules, restricted, fenced16080, line); err != nil {
			return err
		}
	}

	// Leg 2: effective-active (inactive-pruned + expanded) line removals.
	candEff, err := effectiveActiveSetLines19259(candidate, candExpanded)
	if err != nil {
		return fmt.Errorf("permission denied: login class %q restricts configuration paths, and "+
			"the candidate tree cannot be rendered for removal adjudication: %w", class, err)
	}
	activeEff, err := effectiveActiveSetLines19259(active, activeExpanded)
	if err != nil {
		return fmt.Errorf("permission denied: login class %q restricts configuration paths, and "+
			"the active tree cannot be rendered for removal adjudication: %w", class, err)
	}
	candEffSet := canonicalCommitSet17830(candEff)
	for line := range activeEff {
		if canonicalCommitSetsContain17830(candEffSet, line) {
			continue
		}
		if err := adjudicateRemovedLine19259(cfg, class, rules, restricted, fenced16080, line); err != nil {
			return err
		}
	}
	return nil
}

func literalSetLines19259(t *ConfigTree) (map[string]bool, error) {
	set := make(map[string]bool)
	if t == nil {
		return set, nil
	}
	lines, err := t.FormatSetLinesBounded(nil, MaxFormatSetBytes, MaxFormatSetLines)
	if err != nil {
		return nil, err
	}
	for _, l := range lines {
		if l != "" {
			set[l] = true
		}
	}
	return set, nil
}

func effectiveActiveSetLines19259(t *ConfigTree, expanded []string) (map[string]bool, error) {
	set := make(map[string]bool)
	if t == nil {
		return set, nil
	}
	lines, err := formatActiveEffectiveSetLines19259(t)
	if err != nil {
		return nil, err
	}
	for _, l := range lines {
		set[l] = true
	}
	for _, l := range expanded {
		set[l] = true
	}
	return set, nil
}

// authorizeExpandedTree14981 runs the addition leg alone (preserved for direct
// unit tests in authz_config_subtree_16784_test.go).
func authorizeExpandedTree14981(cfg *Config, class string, tree, active *ConfigTree) error {
	if class == "" || tree == nil {
		return nil
	}
	_, restricted, err := ConfigurationLoginRegexesFor(cfg, class)
	if err != nil {
		return fmt.Errorf("permission denied: login class %q has an invalid configuration regex: %w", class, err)
	}
	fenced16080, ferr := CredentialSurchargeCheck16080(cfg, class)
	if ferr != nil {
		return ferr
	}
	if !restricted && !fenced16080 {
		return nil
	}
	lines, err := ExpandedMutationLines(tree)
	if err != nil {
		return fmt.Errorf("permission denied: login class %q restricts configuration paths, and "+
			"the group/interface-range expansion cannot be resolved for adjudication: %w", class, err)
	}
	var activeExpanded []string
	var activeErr error
	if active != nil {
		activeExpanded, activeErr = ExpandedMutationLines(active)
	}
	return authorizeExpandedLines19259(cfg, class, restricted, fenced16080, lines, active, activeExpanded, activeErr)
}

func authorizeExpandedLines19259(
	cfg *Config,
	class string,
	restricted, fenced16080 bool,
	lines []string,
	active *ConfigTree,
	activeExpanded []string,
	activeErr error,
) error {
	// The addition leg's diff membership uses the same structured identity as
	// the removal leg (#17830 fold) over EFFECTIVE-ACTIVE lines only
	// (WithoutInactive ∪ ExpandedMutationLines — #19259): an `inactive:` leaf
	// in active is not live configuration and must never suppress adjudication
	// of an active expanded statement materialized by groups or interface-range.
	var activeSet map[canonicalCommitLineKey17830]bool
	if active != nil {
		activeSet = make(map[canonicalCommitLineKey17830]bool)
		if activeErr == nil {
			for _, l := range activeExpanded {
				activeSet[canonicalCommitLineIdentity17830(l)] = true
			}
		}
		activeEffLines, err := formatActiveEffectiveSetLines19259(active)
		if err != nil {
			return fmt.Errorf("permission denied: login class %q restricts configuration paths, and "+
				"the active tree cannot be rendered for adjudication: %w", class, err)
		}
		for _, l := range activeEffLines {
			activeSet[canonicalCommitLineIdentity17830(l)] = true
		}
	}
	if !restricted {
		// Surcharged-only class: only credential-touching diffs (#16080).
		return authorizeExpandedCredentialDiff16080(cfg, class, lines, activeSet)
	}
	for _, line := range lines {
		if activeSet[canonicalCommitLineIdentity17830(line)] {
			continue
		}
		// A `groups <name> …` line is a definition spelling, not an effective
		// path. Skip it UNLESS the class's rules deny the definition path
		// itself — preserving the per-line verdict without treating an
		// unapplied group as effective config.
		if expandedLineIsGroupDefinition14981(line) {
			if fields := strings.Fields(line); len(fields) >= 3 {
				if !denyConfigurationMatches14981(cfg, class, strings.Join(fields[3:], " ")) &&
					!denyConfigurationMatches14981(cfg, class, strings.Join(fields[1:], " ")) {
					continue
				}
			} else {
				continue
			}
		}
		if err := AuthorizeConfigMutation(cfg, class, nil, line); err != nil {
			return err
		}
	}
	return nil
}

// expandedLineIsGroupDefinition14981 reports whether an expanded set line
// is a `groups <name> …` definition spelling rather than an effective
// path. Expansion strips applied groups and materializes their bodies at
// the apply sites, so a surviving `groups …` line can only be an
// unapplied definition (or a node-view artifact), never effective config.
func expandedLineIsGroupDefinition14981(line string) bool {
	fields := strings.Fields(line)
	return len(fields) >= 2 && fields[1] == "groups"
}

// ConfigClassHasMutationRestriction19259 reports whether class carries either
// a `*-configuration` regex restriction or the #16080/#19258 credential
// surcharge. Callers use this to avoid cloning the candidate tree for
// unrestricted classes (`super-user` / `PermAll` without regexes, or empty
// class). An invalid class regex returns an error (fail closed).
func ConfigClassHasMutationRestriction19259(cfg *Config, class string) (bool, error) {
	if class == "" {
		return false, nil
	}
	_, restricted, err := ConfigurationLoginRegexesFor(cfg, class)
	if err != nil {
		return false, fmt.Errorf("permission denied: login class %q has an invalid configuration regex: %w", class, err)
	}
	if restricted {
		return true, nil
	}
	return CredentialSurchargeCheck16080(cfg, class)
}

// IsConfigMutationLine19259 reports whether line at editPath dispatches a
// gated config mutation verb (resolving `top`/`up` prefixes) or fails strict
// lexing on a mutation verb (#15167 fail-closed). Used by CLI dispatch to skip
// candidate cloning on clean non-mutating lines (`show`, `edit`, bare `up`/
// `top`, `exit`, `help`, `commit`, `rollback`, `load`).
func IsConfigMutationLine19259(editPath []string, line string) bool {
	parts, quoted, lexOK := lexConfigMutationLineStrict15167(line)
	if !lexOK && len(parts) > 0 {
		if configMutationVerbs[parts[0]] || parts[0] == "top" || parts[0] == "up" {
			return true
		}
	}
	editPath, parts, quoted = normalizeEditPath14716(editPath, parts, quoted)
	_, gated := configMutationPaths(editPath, parts, quoted)
	return gated
}

// groupCouldAffectSections19259 reports whether candidate's group stanzas could
// affect a mutation touching topSections (e.g. "interfaces", "security"):
//   - true if any `apply-groups` appears below top level (nested inheritance);
//   - true if any `groups` body contains a `<...>` wildcard; OR
//   - true if any `groups <name>` child section intersects topSections.
//
// This lets edits to unrelated sections on HA clusters skip full expansion
// while never missing wildcard fan-out, nested inheritance, or override unmasking.
func groupCouldAffectSections19259(t *ConfigTree, topSections map[string]bool) bool {
	if t == nil {
		return false
	}
	var hasNestedApplyGroups func(nodes []*Node, depth int) bool
	hasNestedApplyGroups = func(nodes []*Node, depth int) bool {
		for _, n := range nodes {
			if n == nil {
				continue
			}
			if depth > 0 {
				for _, k := range n.Keys {
					if k == "apply-groups" {
						return true
					}
				}
			}
			if depth == 0 && n.Name() == "groups" {
				continue
			}
			if hasNestedApplyGroups(n.Children, depth+1) {
				return true
			}
		}
		return false
	}
	if hasNestedApplyGroups(t.Children, 0) {
		return true
	}
	var nodeHasWildcard func(nodes []*Node) bool
	nodeHasWildcard = func(nodes []*Node) bool {
		for _, n := range nodes {
			if n == nil {
				continue
			}
			for _, k := range n.Keys {
				if strings.Contains(k, "<") && strings.Contains(k, ">") {
					return true
				}
			}
			if nodeHasWildcard(n.Children) {
				return true
			}
		}
		return false
	}
	for _, root := range t.Children {
		if root == nil || root.Name() != "groups" {
			continue
		}
		if len(root.Keys) >= 3 && topSections[root.Keys[2]] {
			return true
		}
		if nodeHasWildcard(root.Children) {
			return true
		}
		for _, grp := range root.Children {
			if grp == nil {
				continue
			}
			if len(grp.Keys) >= 2 && topSections[grp.Keys[1]] {
				return true
			}
			for _, sec := range grp.Children {
				if sec != nil && topSections[sec.Name()] {
					return true
				}
			}
		}
	}
	return false
}

// lineNeedsExpandedAuthz19259 reports whether adjudicating line against
// candidate requires expanded-tree diffing (#14981, #19259):
//   - line itself touches `groups`, `apply-groups`, or `interface-range`;
//   - candidate carries `interfaces interface-range` (O(top-level interfaces))
//     and line mutates under `interfaces`; OR
//   - candidate carries `groups`/`apply-groups` that can affect the mutated
//     top-level section (matching section, wildcard `<...>`, or nested
//     `apply-groups`).
func lineNeedsExpandedAuthz19259(editPath []string, line string, candidate *ConfigTree) bool {
	parts, quoted := lexConfigMutationLine9938(line)
	editPath, parts, quoted = normalizeEditPath14716(editPath, parts, quoted)
	paths, gated := configMutationPaths(editPath, parts, quoted)
	if !gated {
		return false
	}
	var topSections map[string]bool
	touchesInterfaces := false
	for _, p := range paths {
		fields := strings.Fields(p)
		if len(fields) == 0 {
			continue
		}
		if fields[0] == "interfaces" {
			touchesInterfaces = true
		}
		for _, tok := range fields {
			if tok == "groups" || tok == "apply-groups" || tok == "interface-range" {
				return true
			}
		}
		if topSections == nil {
			topSections = make(map[string]bool, len(paths))
		}
		topSections[fields[0]] = true
	}
	if touchesInterfaces && treeHasInterfaceRangeStanzas19259(candidate) {
		return true
	}
	if treeHasGroupStanzas14981(candidate) && groupCouldAffectSections19259(candidate, topSections) {
		return true
	}
	return false
}

// applyExpandedPreviewMutation19259 replays a single config-mode mutation
// onto tree (a candidate clone) for expanded-tree preview adjudication.
// Returns false for unreplayable or malformed lines (the executor refuses
// them, and the commit-time expanded gate remains the backstop).
func applyExpandedPreviewMutation19259(tree *ConfigTree, editPath []string, line string) bool {
	if tree == nil {
		return false
	}
	editPath = NormalizeEditPathTokens(editPath)
	innerRaw := line
	if target, inner, innerLine, ok := ParseTopUpPrefix15082(editPath, line); ok {
		if len(inner) == 0 {
			return false
		}
		editPath = target
		innerRaw = innerLine
	}
	parts, quoted := lexConfigMutationLine9938(innerRaw)
	if len(parts) == 0 || (len(quoted) > 0 && quoted[0]) {
		return false
	}
	switch parts[0] {
	case "set", "delete", "deactivate", "activate":
		// Route flat verbs directly to ParseSetVerbGroupedClosed so a single
		// trailing `;` before EOF (accepted by the store's flat parser) is
		// replayed identically rather than skipped by lexConfigMutationLineStrict15167.
		verb, relPath, relQuoted, relGrouped, closed, err := ParseSetVerbGroupedClosed(innerRaw)
		if err != nil {
			return false
		}
		path := relPath
		pq := relQuoted
		grouped := relGrouped
		if len(editPath) > 0 {
			prefixLen := len(editPath)
			path = make([]string, 0, prefixLen+len(relPath))
			path = append(path, editPath...)
			path = append(path, relPath...)
			pq = make([]bool, prefixLen+len(relQuoted))
			copy(pq[prefixLen:], relQuoted)
			grouped = make([]bool, prefixLen+len(relGrouped))
			copy(grouped[prefixLen:], relGrouped)
		}
		switch verb {
		case "delete":
			_ = tree.DeletePathGrouped(path, grouped)
		case "deactivate":
			_ = tree.DeactivatePathGrouped(path, grouped)
		case "activate":
			_ = tree.ActivatePathGrouped(path, grouped)
		default:
			_ = tree.SetPathQuotedGrouped(path, pq, grouped, closed)
		}
		return true
	case "copy", "rename":
		strictParts, strictQuoted, lexOK := lexConfigMutationLineStrict15167(innerRaw)
		if !lexOK {
			return false
		}
		src, dst, toOK := splitCopyRenameTokens(strictParts, strictQuoted)
		if !toOK {
			return false
		}
		resolvedSrc := make([]string, 0, len(editPath)+len(src))
		resolvedSrc = append(resolvedSrc, editPath...)
		resolvedSrc = append(resolvedSrc, src...)
		resolvedDst := ResolveCopyRenameDestination(editPath, src, dst)
		if strictParts[0] == "copy" {
			return tree.CopyPath(resolvedSrc, resolvedDst) == nil
		}
		return tree.RenamePath(resolvedSrc, resolvedDst) == nil
	case "insert":
		strictParts, strictQuoted, lexOK := lexConfigMutationLineStrict15167(innerRaw)
		if !lexOK {
			return false
		}
		elem, refTokens, isBefore, kwOK := splitInsertTokens(strictParts, strictQuoted)
		if !kwOK {
			return false
		}
		resolvedElem := make([]string, 0, len(editPath)+len(elem))
		resolvedElem = append(resolvedElem, editPath...)
		resolvedElem = append(resolvedElem, elem...)
		if len(refTokens) > len(resolvedElem) {
			return false
		}
		refPath := insertRefPath(resolvedElem, refTokens)
		if isBefore {
			return tree.InsertBefore(resolvedElem, refPath) == nil
		}
		return tree.InsertAfter(resolvedElem, refPath) == nil
	default:
		return false
	}
}

// AuthorizeConfigMutationExpanded adjudicates the effective expanded-tree
// diff (groups/apply-groups and interfaces interface-range, in both the
// addition and removal directions) produced by applying line at editPath
// onto candidate (#14981, #16784, #19259).
//
// Diffing the post-mutation clone against candidate prices only the
// effective paths this line introduces or removes (including range shared
// leaves unmasked when a member's explicit override is deleted or when
// `insert` reorders overlapping ranges), without falsely denying pre-existing
// active stanzas such as `system login`.
func AuthorizeConfigMutationExpanded(cfg *Config, class string, editPath []string, line string, candidate *ConfigTree) error {
	if class == "" || candidate == nil {
		return nil
	}
	restricted, err := ConfigClassHasMutationRestriction19259(cfg, class)
	if err != nil {
		return err
	}
	if !restricted {
		return nil
	}
	if !lineNeedsExpandedAuthz19259(editPath, line, candidate) {
		return nil
	}
	after := candidate.Clone()
	if !applyExpandedPreviewMutation19259(after, editPath, line) {
		return nil
	}
	return AuthorizeExpandedCandidate(cfg, class, after, candidate)
}
