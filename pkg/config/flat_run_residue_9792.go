package config

// #9792 PART 2: the leaf-run gate's lenient-only register.
//
// #9156's gate lists containers whose one-line run compiles differently from
// the separate-lines oracle on the LENIENT path. Every row is lenient-only: the
// schema gate refuses the packed spelling at commit, and Store.Load (boot from
// the persisted DB) and Store.SyncApply (HA sync from the peer) still reach it.
// #9235 established that the reach is real (a tree written before a leaf was
// declared carries the packed spelling) and that the remedy is
// hoistAndSplitRun8939 at the container's compile-time reader, through
// expandRun9235 / expandRunChildren9235. This file resolves the containers for
// the rows #9792 fixes. Each fixed row leaves leafRunKnownDiffer9156 in the same
// change, because the gate's ratchet fails on a listed row that agrees.
//
// A nil resolver disables the expansion at its site without any behavioural
// cell necessarily noticing, so TestFlatRunResidueSchemasResolve9792 pins each
// one non-nil with the leaves its row names.
//
// A container whose instances are NAMED (`interfaces <if>`, `routing-instances
// <ri>`, `bridge-domains <bd>`) declares its body as a WILDCARD, so the walk
// passes a placeholder name ("xpfname") to step into that body. Without it the
// next keyword is consumed as the instance name: `("interfaces", "tunnel")`
// resolves the interface body and `wireguard` then resolves to nil.

func synFloodSchema9792() *schemaNode {
	return refScreenSynFlood.resolve()
}

func limitSessionSchema9792() *schemaNode {
	return refScreenLimitSession.resolve()
}

func securityZoneSchema9792() *schemaNode {
	return refSecurityZone.resolve()
}

// policySchema9792 resolves the policy body at either position compilePolicy
// serves.
func policySchema9792(global bool) *schemaNode {
	if global {
		return resolveSchemaPath9235("security", "policies", "global", "policy")
	}
	return resolveSchemaPath9235("security", "policies", "from-zone", "policy")
}

func nat64RuleSetSchema9792() *schemaNode {
	return refNAT64RuleSet.resolve()
}

func feedServerSchema9792() *schemaNode {
	return refDynamicAddressFeedServer.resolve()
}

func packetFilterSchema9792() *schemaNode {
	return refFlowTraceoptionsPacketFilter.resolve()
}

func bridgeDomainSchema9792() *schemaNode {
	return refBridgeDomainInstance.resolve()
}

func cosInterfaceSchema9792() *schemaNode {
	return refCoSInterfaces.resolve()
}

// samplingFlowServerSchema9792 resolves the collector body. compileSamplingFamily
// serves both families, and the inet and inet6 bodies declare the same leaves
// (TestFlatRunResidueSchemasResolve9792 checks both), so one resolver drives the
// expansion for either.
func samplingFlowServerSchema9792() *schemaNode {
	return refSamplingFlowServer.resolve()
}

func interfaceSchema9792() *schemaNode {
	return refInterfaceInstance.resolve()
}

func gigetherOptionsSchema9792() *schemaNode {
	return refGigetherOptions.resolve()
}

func aggregatedEtherOptionsSchema9792() *schemaNode {
	return refAggregatedEtherOptions.resolve()
}

func redundantEtherOptionsSchema9792() *schemaNode {
	return refRedundantEtherOptions.resolve()
}

func tunnelWireguardSchema9792() *schemaNode {
	return refTunnelWireguard.resolve()
}

func tunnelWireguardPeerSchema9792() *schemaNode {
	return refTunnelWireguardPeer.resolve()
}

// bgpNeighborSchema9792 resolves the neighbor body the #9192 merge reads for
// both the default instance and a routing instance (same declaration).
func bgpNeighborSchema9792() *schemaNode {
	return refBGPNeighbor.resolve()
}

func routingInstanceSchema9792() *schemaNode {
	return refRoutingInstanceInstance.resolve()
}

// preferredRouteSchema9792 resolves the `route <cidr>` body of an ip-monitoring
// preferred-route, directly or under its routing-instance sub-block.
func preferredRouteSchema9792(inInstance bool) *schemaNode {
	if inInstance {
		return resolveSchemaPath9235("services", "ip-monitoring", "policy", "then", "preferred-route", "routing-instance", "route")
	}
	return resolveSchemaPath9235("services", "ip-monitoring", "policy", "then", "preferred-route", "route")
}

func systemSchema9792() *schemaNode {
	return refSystem.resolve()
}

func ntpServerSchema9792() *schemaNode {
	return refNTPServer.resolve()
}

func staticRouteSchema9792() *schemaNode {
	return refStaticRoute.resolve()
}

func pkiCAProfileEnrollmentSchema9792() *schemaNode {
	return refPKICAProfileEnrollment.resolve()
}

func pkiCAProfileRevocationCRLSchema9792() *schemaNode {
	return refPKICAProfileRevocationCRL.resolve()
}

// expandResolvingRuns9792 expands a child only when it is unambiguously a
// packed leaf run of `container`, and passes every other child through
// untouched. It is used at every #9792 site.
//
// hoistAndSplitRun8939 alone is too eager for these readers, and three
// failures measured that:
//   - A leaf whose schema declares no children, but which carries an AST body,
//     is taken for a nested run. Its body is then hoisted to the container,
//     including children that do not resolve there. `system processes { utmd
//     disable; }` lost its disabled process that way (TestSystemConfigSetSyntax).
//   - An unknown trailing token under a known leaf was hoisted beside it. That
//     changed #3332's "not a supported screen option" diagnostic and #8321's
//     single unknown-leaf record (`limit-session source-ip-based 100 extra`).
//   - A whole-body expansion reached into a deep subtree. The `description` at
//     the end of `protocols > bgp > group g > authentication-key k >
//     description d` was hoisted to the routing instance, adding two #9156 rows.
//     The #9234 bound missed it, because `authentication-key` does not declare
//     `description`.
//
// So a child expands only when both of these hold:
//   - its head is a DECLARED, value-bearing, single-valued leaf of the container;
//   - EVERY statement in its run is a declared leaf of the container: each
//     descendant's head in the nested (flat-set) shape, or the token at Keys[2]
//     in the packed (braced) shape. A descendant that is itself a container
//     or wildcard of the container (policy `match`/`then`, #14681) is not a
//     scalar statement and disqualifies the run, in both shapes.
//
// Anything else stays exactly as authored, for the reader's own diagnostics.
func expandResolvingRuns9792(children []*Node, container *schemaNode) []*Node {
	if container == nil || len(children) == 0 {
		return children
	}
	out := make([]*Node, 0, len(children))
	for _, c := range children {
		if packedOrNestedLeafRun9792(c, container) {
			out = append(out, hoistAndSplitRun8939([]*Node{c}, container)...)
			continue
		}
		out = append(out, c)
	}
	return out
}

// expandResolvingRun9792 is expandResolvingRuns9792 for a caller that reads the
// node with FindChild: a shallow clone with the expanded children.
func expandResolvingRun9792(n *Node, container *schemaNode) *Node {
	if n == nil || container == nil || len(n.Children) == 0 {
		return n
	}
	clone := *n
	clone.Children = expandResolvingRuns9792(n.Children, container)
	return &clone
}

// packedOrNestedLeafRun9792 reports whether c is a leaf run of container that
// hoistAndSplitRun8939 may flatten without moving anything the container does
// not declare.
func packedOrNestedLeafRun9792(c *Node, container *schemaNode) bool {
	if c == nil || len(c.Keys) == 0 {
		return false
	}
	head := container.children[c.Keys[0]]
	if head == nil || len(head.children) > 0 || head.wildcard != nil || head.multi {
		return false
	}
	if len(c.Children) == 0 {
		if len(c.Keys) < 2 {
			return false // a lone leaf is not a run
		}
		// Packed continuations may be split only at leaf keywords. A container
		// token owns a body, so splitting there promotes later body tokens into
		// the enclosing scope (#13108).
		for i := 1 + head.args; i < len(c.Keys); i++ {
			if child := container.children[c.Keys[i]]; child != nil {
				if len(child.children) > 0 || child.wildcard != nil {
					return false
				}
				i += child.args
			}
		}
		// #14442: the continuation starts right after the head's own
		// tokens — Keys[1+args], not a fixed Keys[2]. A flag head
		// (args:0, e.g. interface `disable`) carries its tail at
		// Keys[1]; the old fixed index required a value-bearing head
		// and silently refused every flag-first run.
		cont := 1 + head.args
		return cont < len(c.Keys) && container.children[c.Keys[cont]] != nil
	}
	// #14442: a flag head (args:0, no value) can also carry a nested
	// run — SetPath nests `disable description uplink` as
	// [disable] > [description uplink]. The old `len(Keys) < 2` gate
	// rejected it for lacking a value the flag never had, so the tail
	// stayed nested where FindChild cannot see it. A value-bearing
	// head still requires its value token.
	if head.args > 0 && len(c.Keys) < 2 {
		return false
	}
	return allDescendantsDeclared9792(c, container)
}

func allDescendantsDeclared9792(n *Node, container *schemaNode) bool {
	for _, ch := range n.Children {
		if ch == nil || len(ch.Keys) == 0 {
			return false
		}
		child := container.children[ch.Keys[0]]
		if child == nil {
			return false
		}
		// #14681: a declared child that owns a body (a container such as
		// policy `match`/`then`, or a wildcard instance) is not a scalar
		// statement of this container. Hoisting it would lift its whole
		// subtree into policyLeaves, where policyUnresolvedScalarLeafTails
		// then sees only clean len-2 scalar leaves while compilePolicy
		// reads `match`/`then` from the unexpanded node — the hoisted
		// clause is compiled by nobody and a nested `then deny` is
		// silently dropped to permit. The packed branch above already
		// applies this guard (#13108); mirror it here. A `multi` child
		// stays admissible: its children are its values (#2419), not a
		// body the container compiles separately.
		if len(child.children) > 0 || child.wildcard != nil {
			return false
		}
		if !allDescendantsDeclared9792(ch, container) {
			return false
		}
	}
	return true
}

// expandWireguardRuns19193 expands scalar-headed flat-set and packed runs
// under `tunnel wireguard`, including runs whose continuation is the declared
// `peer` container (#19193, restoring #13215 after #14681).
//
// #14681 tightened allDescendantsDeclared9792 globally to reject container and
// wildcard descendants because readers such as compilePolicy call
// expandResolvingRun9792 only for scalar leaves while reading containers
// (`match`/`then`) from the unexpanded node — hoisting a container there left
// nobody compiling it. parseTunnelWireguard compiles EVERY declared child
// (`listen-port`, `private-key`, and `peer`) from the expanded slice (#13215),
// so hoisting a declared `peer` tail out of a scalar leaf (`listen-port 51820
// peer <key> allowed-ips ...`) preserves the authored peer on both strict and
// lenient loads without relaxing the shared #14681 guard for policy or any
// other #9792 caller.
//
// After hoisting, any childless `peer` leaf node carrying trailing top-level
// `wireguard` keywords (`peer`, `listen-port`, `private-key`) past the peer's
// pubkey argument is split into sibling nodes so multi-peer and post-peer
// flat-set runs (`listen-port 51820 peer <k1> allowed-ips ... peer <k2> ...`
// or `... private-key <kA>`) compile identically to separate `set` lines.
func expandWireguardRuns19193(children []*Node, container *schemaNode) []*Node {
	if container == nil || len(children) == 0 {
		return children
	}
	out := make([]*Node, 0, len(children))
	for _, c := range children {
		if wireguardContainerTailRun19193(c, container) {
			hoisted := hoistAndSplitRun8939([]*Node{c}, container)
			out = append(out, splitWireguardPackedPeerRun19193(hoisted, container)...)
			continue
		}
		out = append(out, c)
	}
	return out
}

func wireguardContainerTailRun19193(c *Node, container *schemaNode) bool {
	if c == nil || len(c.Keys) == 0 {
		return false
	}
	head := container.children[c.Keys[0]]
	if head == nil || len(head.children) > 0 || head.wildcard != nil || head.multi {
		return false
	}
	if len(c.Children) == 0 {
		cont := 1 + head.args
		return cont < len(c.Keys) && container.children[c.Keys[cont]] != nil
	}
	if head.args > 0 && len(c.Keys) < 2 {
		return false
	}
	return allDescendantsDeclaredOrContainer19193(c, container)
}

func allDescendantsDeclaredOrContainer19193(n *Node, container *schemaNode) bool {
	for _, ch := range n.Children {
		if ch == nil || len(ch.Keys) == 0 {
			return false
		}
		child := container.children[ch.Keys[0]]
		if child == nil {
			return false
		}
		// A declared container/wildcard child (e.g. `peer <pubkey>`) owns its
		// own body; its children (`allowed-ips`, `endpoint`, ...) belong to
		// `peer`, not to the enclosing `wireguard` schema. A `multi` child's
		// children are its values (#2419).
		if len(child.children) > 0 || child.wildcard != nil || child.multi {
			continue
		}
		if !allDescendantsDeclaredOrContainer19193(ch, container) {
			return false
		}
	}
	return true
}

// splitWireguardPackedPeerRun19193 splits a hoisted childless `peer` leaf node
// whose Keys carry additional top-level `wireguard` statements (`peer`,
// `listen-port`, `private-key`) past the peer's pubkey slot (`Keys[2:]`).
// None of `peer`'s body keywords (`allowed-ips`, `endpoint`,
// `persistent-keepalive`, `preshared-key`) appear in `wireguard`'s schema, so
// top-level boundaries are unambiguous; unknown tokens inside a peer stay
// attached to that peer for downstream fail-closed handling.
func splitWireguardPackedPeerRun19193(nodes []*Node, container *schemaNode) []*Node {
	var out []*Node
	for _, n := range nodes {
		if n == nil || len(n.Children) > 0 || len(n.Keys) <= 2 || n.Keys[0] != "peer" {
			out = append(out, n)
			continue
		}
		cut := []int{0}
		for i := 2; i < len(n.Keys); i++ {
			sib := container.children[n.Keys[i]]
			if sib == nil {
				continue
			}
			cut = append(cut, i)
			i += sib.args
		}
		if len(cut) == 1 {
			out = append(out, n)
			continue
		}
		for idx, start := range cut {
			end := len(n.Keys)
			if idx+1 < len(cut) {
				end = cut[idx+1]
			}
			seg := &Node{
				Keys:       append([]string(nil), n.Keys[start:end]...),
				IsLeaf:     true,
				Annotation: n.Annotation,
				Inactive:   n.Inactive,
				Line:       n.Line,
				Column:     n.Column,
			}
			if len(n.KeysQuoted) == len(n.Keys) {
				seg.setKeysQuoted(n.KeysQuoted[start:end])
			}
			if len(n.KeysBracketed) == len(n.Keys) {
				seg.setKeysBracketed(n.KeysBracketed[start:end], n.BracketedClosed)
			}
			out = append(out, seg)
		}
	}
	return out
}
