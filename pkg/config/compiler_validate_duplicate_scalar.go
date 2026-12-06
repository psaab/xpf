package config

import (
	"fmt"
	"strings"
)

// compiler_validate_duplicate_scalar.go carries the #14448 (DR20-H2)
// duplicate-singleton-scalar gate for `system services web-management
// api-auth` class / expires leaves.
//
// Mechanism: the api-auth reader in compileSystem read `class` and
// `expires` with FindChild (first sibling wins) at six sites — default,
// per-user, and per-key. A config carrying
// `class super-user; class read-only;` therefore installed the
// permissive super-user class (PermAll via ResolveClassPermissions for
// every credential inheriting the default), and
// `expires 2099-01-01; expires 2020-01-01;` installed the far-future
// expiry, so a credential the config revokes stayed valid
// (daemon_run_servers.go addCredential checks now.Before(expires)).
// validateWebManagementAuthStrict reads only the COMPILED config and
// cannot see the dropped second value, so no compiled-config gate can
// catch this — the check must run on the AST.
//
// Doctrine (mirrors #5180 / #6455 duplicate gates): strict commit
// rejects a conflicting duplicate naming the scope, leaf, and both
// values; the tolerant load / peer-sync path warns and keeps the
// reader's (now Junos last-wins) result so an already-persisted config
// still boots (#1960 no-brick). Identical repeats are not conflicts.
//
// Scope is strictly class / expires: password / secret duplicates in
// the same block are a different (MEDIUM, rotation-failure) mechanism
// and the api-key multi-value accumulation is unchanged.
//
// The gate runs on the inactive-pruned clone before compilation, walking
// every system -> services -> web-management -> api-auth node with
// forEachChild at each level (a duplicate split across two sibling
// api-auth / web-management / services / system blocks is therefore
// also caught, matching how compileSections pools repeated top-level
// stanzas). When the candidate applies groups (#19257), it also inspects
// every effective cluster-node view (node0, node1, generic fallback when
// neither expands, plus any explicit non-0/1 nodeID), where same-group
// duplicates survive ExpandGroups via group_api_auth_scalar.go while
// inline overrides and distinct-group precedence resolve cleanly.
func validateAPIAuthDuplicateScalarAST(tree *ConfigTree, nodeID *int, lenient bool) ([]string, error) {
	if tree == nil {
		return nil, nil
	}
	var conflicts []string
	seen := map[string]bool{}
	appendConflicts := func(view *ConfigTree) {
		for _, c := range collectAPIAuthDuplicateScalarConflicts(view) {
			if seen[c] {
				continue
			}
			seen[c] = true
			conflicts = append(conflicts, c)
		}
	}

	appendConflicts(tree)
	if treeHasGroupApplications11063(tree) && groupsMentionAPIAuth(tree) {
		for _, view := range effectiveNodeViewsForNodes(tree, nodeID, false, true) {
			appendConflicts(view)
		}
	}

	if len(conflicts) == 0 {
		return nil, nil
	}
	if !lenient {
		return nil, fmt.Errorf("%s", conflicts[0])
	}
	warnings := make([]string, 0, len(conflicts))
	for _, c := range conflicts {
		warnings = append(warnings, c+" (downgraded to warning on tolerant path; last value wins)")
	}
	return warnings, nil
}

func collectAPIAuthDuplicateScalarConflicts(tree *ConfigTree) []string {
	if tree == nil {
		return nil
	}
	type scalarKey struct {
		scope string
		leaf  string
	}
	valuesByScope := make(map[scalarKey][]string)
	var scalarOrder []scalarKey
	add := func(scope, leaf string, values []string) {
		key := scalarKey{scope: scope, leaf: leaf}
		if _, ok := valuesByScope[key]; !ok {
			scalarOrder = append(scalarOrder, key)
		}
		valuesByScope[key] = append(valuesByScope[key], values...)
	}

	sysSchema := systemSchema9792()
	svcSchema := refSystemServices.resolve()
	wmSchema := svcSchema.children["web-management"]
	apiAuthSchema := refWebMgmtAPIAuth.resolve()
	visitAPIAuth := func(authNode *Node) {
		authNode = packedBody(authNode, apiAuthSchema)
		add("default", "class", apiAuthLeafValues(authNode, "class"))
		add("default", "expires", apiAuthLeafValues(authNode, "expires"))
		for _, inst := range namedInstances(authNode.FindChildren("user")) {
			scope := fmt.Sprintf("user %q", inst.name)
			add(scope, "class", apiAuthLeafValues(inst.node, "class"))
			add(scope, "expires", apiAuthLeafValues(inst.node, "expires"))
		}
		for _, inst := range namedInstances(authNode.FindChildren("key")) {
			scope := fmt.Sprintf("key %q", inst.name)
			add(scope, "class", apiAuthLeafValues(inst.node, "class"))
			add(scope, "expires", apiAuthLeafValues(inst.node, "expires"))
		}
	}
	visitWebMgmt := func(wmNode *Node) {
		if wmNode == nil || wmNode.Name() != "web-management" {
			return
		}
		children := wmNode.Children
		if len(wmNode.Keys) > 1 && wmSchema != nil {
			children = packedBodyChildren(wmNode, wmSchema)
		}
		for _, c := range children {
			if c != nil && c.Name() == "api-auth" {
				visitAPIAuth(c)
			}
		}
	}
	visitServices := func(svcNode *Node) {
		if svcNode == nil || svcNode.Name() != "services" {
			return
		}
		for _, c := range packedBodyChildren(svcNode, svcSchema) {
			visitWebMgmt(c)
		}
	}
	_ = forEachChild(tree.Children, "system", func(systemNode *Node) error {
		for _, c := range expandResolvingRuns9792(systemNode.Children, sysSchema) {
			visitServices(c)
		}
		if len(systemNode.Keys) > 1 && systemNode.Keys[1] == "services" {
			for _, c := range packedBodyChildren(systemNode, sysSchema) {
				visitServices(c)
			}
		}
		return nil
	})

	var conflicts []string
	for _, key := range scalarOrder {
		distinct := distinctNonEmptyAPIAuthValues(valuesByScope[key])
		if len(distinct) < 2 {
			continue
		}
		conflicts = append(conflicts, fmt.Sprintf(
			"system services web-management api-auth %s: conflicting duplicate %q values %q and %q — "+
				"a single-valued api-auth leaf cannot have conflicting values; the merged "+
				"scope has no safe effective restriction (#14448)",
			key.scope, key.leaf, distinct[0], distinct[len(distinct)-1]))
	}

	return conflicts
}

// groupsMentionAPIAuth reports whether any group definition in tree contains
// an `api-auth` token or a wildcard-scoped `class`/`expires` leaf, allowing
// validateAPIAuthDuplicateScalarAST to skip unnecessary group-expansion clones
// when groups do not touch api-auth (#19257).
func groupsMentionAPIAuth(tree *ConfigTree) bool {
	if tree == nil {
		return false
	}
	for _, g := range tree.FindChildren("groups") {
		if nodesMentionAPIAuth(g.Children, false) {
			return true
		}
	}
	return false
}

func nodesMentionAPIAuth(nodes []*Node, underWildcard bool) bool {
	for _, n := range nodes {
		if n == nil {
			continue
		}
		wild := underWildcard || keysContainWildcard(n.Keys)
		for _, k := range n.Keys {
			if k == "api-auth" {
				return true
			}
			if wild && (k == "class" || k == "expires") {
				return true
			}
		}
		if len(n.Children) > 0 && nodesMentionAPIAuth(n.Children, wild) {
			return true
		}
	}
	return false
}

// apiAuthLeafValues returns the authored values of every `leaf` sibling
// on node, in authored order. Empty class values are skipped, mirroring
// the reader's nodeVal(...) != "" guard (an empty class never installs).
func apiAuthLeafValues(node *Node, leaf string) []string {
	if node == nil {
		return nil
	}
	var values []string
	for _, ch := range node.FindChildren(leaf) {
		v := nodeVal(ch)
		if v == "" {
			continue
		}
		values = append(values, v)
	}
	return values
}

func distinctNonEmptyAPIAuthValues(values []string) []string {
	var distinct []string
	seen := map[string]bool{}
	for _, v := range values {
		v = strings.TrimSpace(v)
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		distinct = append(distinct, v)
	}
	return distinct
}

// lastAPIAuthClass returns the last non-empty `class` sibling value on
// node, or "" when no class sibling carries a value (the caller then
// keeps its inherited/default class). Junos last-wins counterpart of
// the pre-#14448 FindChild first-wins read.
func lastAPIAuthClass(node *Node) string {
	class := ""
	for _, ch := range node.FindChildren("class") {
		if v := nodeVal(ch); v != "" {
			class = v
		}
	}
	return class
}

// lastAPIAuthExpires returns the last `expires` sibling value on node
// parsed with ParseAPIAuthExpiry, reporting whether any expires sibling
// was present. The caller keeps its inherited/default expiry when no
// sibling is present. Parse errors keep the pre-#14448 behaviour
// (zero-value result of the ignored error is only installed when a
// sibling exists, exactly as the FindChild read did).
func lastAPIAuthExpires(node *Node) (string, bool) {
	raw, present := "", false
	for _, ch := range node.FindChildren("expires") {
		raw, present = nodeVal(ch), true
	}
	return raw, present
}
