package config

import (
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

func compileRoutingOptions(node *Node, ro *RoutingOptionsConfig, instanceName string, warnings *[]string) error {
	// #11314: SetPath can encode multiple routing-options leaves as a chain
	// under the first leaf. Split declared siblings before FindChild so a
	// router-id does not silently swallow a following autonomous-system. Work
	// on a shallow copy; strict gates still need the authored tree.
	flatChildren := expandFlatRun(node.Children, schemaRoutingOptions)
	if len(flatChildren) != len(node.Children) {
		normalized := *node
		normalized.Children = flatChildren
		node = &normalized
	}
	// Parse autonomous-system
	if asNode := node.FindChild("autonomous-system"); asNode != nil {
		if v := nodeVal(asNode); v != "" {
			if n, err := strconv.ParseUint(v, 10, 32); err == nil {
				ro.AutonomousSystem = uint32(n)
			}
		}
	}
	// `routing-options router-id` is a global protocol default. Per-instance
	// routing-options has a separate schema and does not admit this leaf.
	if instanceName == "" {
		if routerIDNode := node.FindChild("router-id"); routerIDNode != nil {
			ro.routerID = nodeVal(routerIDNode)
		}
		for _, bmpNode := range node.FindChildren("bmp") {
			if err := compileBMPConfig(bmpNode, ro); err != nil {
				return err
			}
		}
	}

	// Parse forwarding-table { export <policy>; }
	//
	// #6659: read EVERY value. The leaf is declared `multi: true`, so
	// `export [ p1 p2 ]` collapses onto Keys[1:] and `export { p1; p2; }` onto
	// Children; nodeVal kept only the first, which meant the second policy was
	// neither rendered NOR reference-checked — a dangling reference in slot 2
	// committed clean. The strict gate now rejects a multi-valued list.
	//
	// #6673: the SCALAR keeps the verbatim pre-#6659 statement — FindChild plus
	// nodeVal, assigned once per compileRoutingOptions invocation. It is NOT
	// ForwardingTableExports[0]. Two authoring shapes make the two differ, and
	// both change which policy the FRR renderer installs:
	//
	//   - an EMPTY value in the first slot. `export [ "" p1 ];`, `export [ ];
	//     export p1;`, `export { ""; p1; }` and the flat-set `export ""` +
	//     `export p1` pair all select "" (no export policy) under nodeVal, but
	//     [0] over an empty-filtered list selects p1 — silently ENABLING an
	//     ECMP/consistent-hash policy the operator had blanked out.
	//   - two top-level `routing-options` roots (a `load override` artifact:
	//     the parser keeps repeated same-key blocks as separate siblings, and
	//     compiler_dispatch.go calls this function for each). The scalar
	//     assignment re-runs per root, so the LAST root wins, exactly as before
	//     #6659; an append-then-[0] made the FIRST root win instead.
	//
	// The plural still accumulates across roots, which is what the reference
	// gate wants (every named policy must exist) and what makes the cardinality
	// gate see the ambiguity.
	//
	// #6714: the LIST accumulates across every `forwarding-table` block, the
	// SCALAR still comes from the first one.
	//
	// The parser keeps repeated same-keyed blocks as siblings, so
	// `forwarding-table { export p1; } forwarding-table { export p2; }` inside
	// ONE `routing-options` root is two nodes. The pre-#6714 FindChild read
	// took the first block only, which left p2 invisible to BOTH halves: it was
	// neither rendered NOR reference-checked, and the cardinality gate below
	// could not see the ambiguity it exists to reject, so the config committed
	// clean while exactly one of the two authored policies took effect. That is
	// the same defect as the `export` LEAF one line down, one level up the tree.
	//
	// Only the plural widens. ForwardingTableExport is the value the FRR
	// renderer installs, and master selected it from the FIRST block; keeping
	// that binding means this change cannot move which policy renders on any
	// config, it can only make an ambiguous one operator-visible — strict
	// rejects at commit, tolerant load / peer-sync warns and renders the same
	// policy as before (#1960 no-brick). Two blocks naming the SAME policy
	// still commit clean: validateForwardingTableExportSingleStrict counts
	// DISTINCT non-empty values (#6673).
	for i, ftNode := range node.FindChildren("forwarding-table") {
		for _, expNode := range ftNode.FindChildren("export") {
			ro.ForwardingTableExports = append(ro.ForwardingTableExports, multiLeafAuthoredValues(expNode)...)
		}
		// The FIRST block, not the first block that HAS an export: master
		// resolved `forwarding-table` with FindChild and then looked for an
		// export inside whatever it got, so a leading export-less block left
		// the scalar unset. Selecting the next block's export instead would
		// make this change render a policy master did not, which is the one
		// thing it must not do.
		if i > 0 {
			continue
		}
		if expNode := ftNode.FindChild("export"); expNode != nil {
			ro.ForwardingTableExport = nodeVal(expNode)
		}
	}

	// Parse rib <name> { static { route ... } }, accepting only the table whose
	// scope matches this routing-options block. The global block owns bare
	// inet.0 / inet6.0; an instance block owns only <instance>.inet.0 /
	// <instance>.inet6.0. A qualified rib from another scope must not be
	// silently filed into the current instance's route list.
	// Collect every `static` block under this rib. The flat spelling
	// `rib inet.0 { static { ... } }` carries the block as a direct child
	// of the named rib node. The hierarchical spelling
	// `rib { inet.0 { static { ... } } }` instead nests the table name as
	// an unnamed child (`rib` with one child `inet.0` ...), so a direct
	// FindChild("static") misses it and every route is silently dropped
	// (#15777). Unwrap that one extra level, and honour every `rib` /
	// `static` sibling rather than only the first.
	var ribBlocks []struct {
		name   string
		static []*Node
	}
	for _, ribNode := range node.FindChildren("rib") {
		if len(ribNode.Keys) >= 2 {
			ribBlocks = append(ribBlocks, struct {
				name   string
				static []*Node
			}{nodeVal(ribNode), ribNode.FindChildren("static")})
			continue
		}
		for _, tableNode := range ribNode.Children {
			ribBlocks = append(ribBlocks, struct {
				name   string
				static []*Node
			}{tableNode.Name(), tableNode.FindChildren("static")})
		}
	}
	for _, ribBlock := range ribBlocks {
		ribName := ribBlock.name
		if ribMatchesRoutingOptionsScope(ribName, instanceName) {
			for _, ribStatic := range ribBlock.static {
				if ribName == "inet6.0" || strings.HasSuffix(ribName, ".inet6.0") {
					ro.Inet6StaticRoutes = compileStaticRoutes(ribStatic, ro.Inet6StaticRoutes)
				} else {
					ro.StaticRoutes = compileStaticRoutes(ribStatic, ro.StaticRoutes)
				}
			}
			continue
		}
		// Not implemented in this scope. Record it ONLY when routes were
		// actually lost; an empty rib discards nothing.
		for _, ribStatic := range ribBlock.static {
			compiledRoutes := compileStaticRoutes(ribStatic, nil)
			if n := len(foldDistinctStaticRouteAliases(compiledRoutes)); n > 0 {
				ro.UnhandledRibs = append(ro.UnhandledRibs, UnhandledRib{Name: ribName, Routes: n})
			}
		}
	}

	staticNode := node.FindChild("static")
	if staticNode != nil {
		ro.StaticRoutes = compileStaticRoutes(staticNode, ro.StaticRoutes)
	}

	// Parse every rib-groups container. Duplicate names in one container are
	// folded before compilation; definitions across containers or roots merge
	// here in source order.
	for _, rgNode := range node.FindChildren("rib-groups") {
		if ro.RibGroups == nil {
			ro.RibGroups = make(map[string]*RibGroup)
		}
		for _, inst := range namedInstances([]*Node{rgNode}) {
			mergeRibGroupDefinition(ro.RibGroups, compileRibGroup(inst.name, inst.node), warnings)
		}
	}

	// Parse generate routes (aggregate routes). #15658: fold every
	// `generate` container (a repeated container is already merged by the
	// #12120 duplicate-block fold, but multiple routing-options roots and
	// flat-set siblings still arrive here) and merge same-masked-prefix
	// definitions deterministically — first spelling wins for Prefix,
	// Discard latches, first non-empty Policy wins, and last explicit
	// Preference (HasPreference, #19270) wins — so FRR and userspace
	// consume one route per prefix instead of divergent duplicates. The
	// #8939 packed-run control in routing_packed_runs_8939_test.go pins
	// that `discard` + `policy P` on one prefix land on ONE route.
	for _, genNode := range node.FindChildren("generate") {
		for _, routeInst := range namedInstances(genNode.FindChildren("route")) {
			prefix := routeInst.name
			if prefix == "" {
				continue
			}
			gr := &GenerateRoute{
				Prefix:     prefix,
				Preference: DefaultGenerateRoutePreference,
			}
			// Scan inline keys before child statements (matching
			// compileStaticRoutes and packedBodyChildren) so an inner/later
			// braced child overrides an outer/earlier inline tail on hybrid
			// forms (`route X/Y preference 150 { preference 200; }`).
			tail := instanceValueTail(routeInst.node, prefix)
			for i := 0; i < len(tail); i++ {
				switch tail[i] {
				case "discard":
					gr.Discard = true
				case "policy":
					if i+1 < len(tail) {
						gr.Policy = tail[i+1]
						i++
					}
				case "preference":
					if i+1 < len(tail) {
						if n, err := strconv.Atoi(tail[i+1]); err == nil && n > 0 {
							gr.Preference = n
							gr.HasPreference = true
						}
						i++
					}
				}
			}
			// #8939: split a packed run before reading. `generate route <p>
			// discard policy P` nests as `[route <p>] > [discard policy P]`, so
			// FindChild("discard") matched and `policy P` -- sitting on that
			// same node's Keys -- was never read. The generated route was
			// installed with no policy, which is the opposite of what the
			// operator wrote: a policy is what SELECTS the contributing routes,
			// so without it the aggregate's contributor set is unconstrained.
			routeChildren := expandFlatRun(routeInst.node.Children, generateRouteSchema8939())
			for _, rc := range routeChildren {
				switch rc.Name() {
				case "policy":
					if v := nodeVal(rc); v != "" {
						gr.Policy = v
					}
				case "discard":
					gr.Discard = true
				case "preference":
					if v := nodeVal(rc); v != "" {
						if n, err := strconv.Atoi(v); err == nil && n > 0 {
							gr.Preference = n
							gr.HasPreference = true
						}
					}
				}
			}
			ro.GenerateRoutes = mergeGenerateRoute(ro.GenerateRoutes, gr)
		}
	}

	// Parse interface-routes { rib-group { inet X; inet6 Y; } }
	compileInterfaceRoutesRibGroup(node, ro)

	return nil
}

// compileInterfaceRoutesRibGroup reads `interface-routes { rib-group ... }`
// from node (a routing-options node) into ro. Only non-empty values
// overwrite, so layering a direct RI selector and a nested routing-options
// selector does not erase one family with the other's empty slot (#15659).
func compileInterfaceRoutesRibGroup(node *Node, ro *RoutingOptionsConfig) {
	if irNode := node.FindChild("interface-routes"); irNode != nil {
		compileInterfaceRoutesRibGroupFromNode(irNode, ro)
	}
}

// compileInterfaceRoutesRibGroupFromNode reads the rib-group selectors from
// an `interface-routes` node itself (the direct per-instance placement,
// #15659). Only non-empty values overwrite.
func compileInterfaceRoutesRibGroupFromNode(irNode *Node, ro *RoutingOptionsConfig) {
	if rgNode := irNode.FindChild("rib-group"); rgNode != nil {
		// #8939: split a packed run. `rib-group inet RG inet6 RG` is ONE
		// command and SetPath nests the second family onto the first
		// rather than making them siblings, so this loop saw `inet` and
		// dropped the v6 rib-group with it — a leak the operator asked
		// for that silently does not happen for one family.
		for _, rgChild := range expandFlatRun(rgNode.Children, interfaceRoutesRibGroupSchema8939()) {
			switch rgChild.Name() {
			case "inet":
				if v := nodeVal(rgChild); v != "" {
					ro.InterfaceRoutesRibGroup = v
				}
			case "inet6":
				if v := nodeVal(rgChild); v != "" {
					ro.InterfaceRoutesRibGroupV6 = v
				}
			}
		}
		// Also handle inline: "rib-group inet NAME" or "rib-group inet6 NAME"
		for i := 1; i < len(rgNode.Keys)-1; i++ {
			switch rgNode.Keys[i] {
			case "inet":
				if v := rgNode.Keys[i+1]; v != "" {
					ro.InterfaceRoutesRibGroup = v
				}
			case "inet6":
				if v := rgNode.Keys[i+1]; v != "" {
					ro.InterfaceRoutesRibGroupV6 = v
				}
			}
		}
	}
}

// ribMatchesRoutingOptionsScope reports whether ribName selects the main
// unicast table in global routing-options or the current instance's own table.
// Keeping the selector scope check separate from family handling prevents a
// qualified rib from another scope being silently installed in the enclosing
// scope's route list.
func ribMatchesRoutingOptionsScope(ribName, instanceName string) bool {
	if instanceName == "" {
		return ribName == "inet.0" || ribName == "inet6.0"
	}
	return ribName == instanceName+".inet.0" || ribName == instanceName+".inet6.0"
}

// isRouteInlineKeyword reports whether tok is a static-route clause keyword in
// the fully-inline route-keys form (`route <dst> next-hop a b qualified-next-hop
// ...`). Used to bound a multi-value next-hop gateway run (#3872) so it stops
// at the next clause instead of swallowing a following keyword as a gateway.
func isRouteInlineKeyword(tok string) bool {
	switch tok {
	case "next-hop", "qualified-next-hop", "next-table", "discard", "reject", "no-install", "preference", "metric", "interface", "label", "weight":
		return true
	}
	return false
}

// interfaceOnlyNextHopValue reports whether raw — authored as a next-hop
// gateway scalar with NO egress-interface modifier — is a bare interface
// name rather than an address. It is the #12036 promotion predicate, shared
// by the plain `next-hop` and (since #12909) qualified-next-hop compilers so
// both clause families normalize an interface-valued gateway identically.
func interfaceOnlyNextHopValue(raw string) bool {
	return !isRouteInlineKeyword(raw) && !strings.Contains(raw, "@") &&
		net.ParseIP(raw) == nil && plausibleInterfaceName(raw)
}

// splitAtNextHopValue splits the validator-accepted scalar
// `ip@interface` / `@interface` form (ValidateStaticNextHop) into its
// address and interface parts. ok is false for any other value, and for
// malformed '@' values the validator rejects at strict commit (empty or
// implausible interface part, unparseable IP part), so tolerant loads
// keep the raw scalar for the FRR operand belt to drop exactly as before.
func splitAtNextHopValue(raw string) (address, iface string, ok bool) {
	ipPart, ifPart, hasAt := strings.Cut(raw, "@")
	if !hasAt || ifPart == "" || !plausibleInterfaceName(ifPart) {
		return "", "", false
	}
	if ipPart != "" && net.ParseIP(ipPart) == nil {
		return "", "", false
	}
	return ipPart, ifPart, true
}

// staticNextHopEntry compiles a scalar `next-hop <value>`. A bare interface
// name is a valid Junos next-hop and must be represented as an interface-only
// entry so both FRR and the userspace snapshot install the same dev route
// (#12036). The scalar `ip@interface` / `@interface` form the validator
// accepts is split into the structured Address+Interface form (#14378):
// stored raw in Address, FRR's netip operand gate rejected '@' and the
// renderer silently dropped the route while the userspace FIB split '@'
// and installed it — the two FIBs disagreed. An explicit structured
// `interface <iface>` modifier (iface != "") stays authoritative and the
// scalar is left untouched.
func staticNextHopEntry(raw, iface string) NextHopEntry {
	if iface == "" && interfaceOnlyNextHopValue(raw) {
		return NextHopEntry{Interface: raw}
	}
	if iface == "" {
		if addr, ifName, ok := splitAtNextHopValue(raw); ok {
			return NextHopEntry{Address: addr, Interface: ifName}
		}
	}
	return NextHopEntry{Address: raw, Interface: iface}
}

// staticRouteMergeKey identifies routes by their masked destination prefix,
// not by the exact CIDR spelling authored in the config. Keep the raw value as
// a fallback for malformed input; strict validation reports those before the
// compiled routes are used.
//
// The key is FAMILY-PRESERVING: netip keeps an IPv4-mapped IPv6 prefix
// (::ffff:192.0.2.0/120) in the 128-bit space while net.ParseCIDR folds it to
// the 32-bit "192.0.2.0/24", so keying on prefix.String() merged a native-IPv4
// route with a mapped-IPv6 route and silently dropped the second disposition
// (#12084 Astra R1). Prefixing the masked identity with its family keeps them
// distinct even where their normalized address text could coincide.
func staticRouteMergeKey(destination string) string {
	if prefix, err := netip.ParsePrefix(destination); err == nil {
		masked := prefix.Masked()
		if masked.Addr().Is6() {
			return "v6\x00" + masked.String()
		}
		return "v4\x00" + masked.String()
	}
	if _, prefix, err := net.ParseCIDR(destination); err == nil {
		// Keep accepting mask spellings supported by net.ParseCIDR but not
		// netip.ParsePrefix (for example, a zero-padded prefix length).
		if slash := strings.LastIndexByte(destination, '/'); slash >= 0 {
			if addr, err := netip.ParseAddr(destination[:slash]); err == nil {
				bits, _ := prefix.Mask.Size()
				masked := netip.PrefixFrom(addr, bits).Masked()
				if masked.Addr().Is6() {
					return "v6\x00" + masked.String()
				}
				return "v4\x00" + masked.String()
			}
		}
	}
	return destination
}

// Thin wrapper over the shared appendMaskAlias (#17211); see
// cidr_mask_alias.go for the doctrine and the empty-string policy.
func appendStaticRouteDestinationAlias(route *StaticRoute, destination string) {
	if route == nil {
		return
	}
	appendMaskAlias(route.Destination, &route.destinationAliases, destination)
}

func appendStaticRouteNoDispositionAliases(existing, route *StaticRoute) {
	if existing == nil || route == nil {
		return
	}
	appendDestination := func(destination string) {
		if destination == "" {
			return
		}
		for _, prior := range existing.noDispositionAliases {
			if prior == destination {
				return
			}
		}
		existing.noDispositionAliases = append(existing.noDispositionAliases, destination)
	}
	if !staticRouteHasDisposition(existing) {
		appendDestination(existing.Destination)
	}
	if !staticRouteHasDisposition(route) {
		appendDestination(route.Destination)
	}
	for _, destination := range route.noDispositionAliases {
		appendDestination(destination)
	}
}

func appendStaticRouteNextTableConflict(route *StaticRoute, target string) {
	if route == nil || target == "" {
		return
	}
	for _, existing := range route.competingNextTableTargets {
		if existing == target {
			return
		}
	}
	route.competingNextTableTargets = append(
		route.competingNextTableTargets, target)
}

func setStaticRouteNextTable(route *StaticRoute, raw string) {
	if route == nil || raw == "" {
		return
	}
	target := parseNextTableInstance(raw)
	if route.NextTable != "" && route.NextTable != target {
		appendStaticRouteNextTableConflict(route, route.NextTable)
		appendStaticRouteNextTableConflict(route, target)
	}
	route.NextTableRaw = raw
	route.NextTable = target
}

func appendStaticRouteNextHopsDeduped(existing *StaticRoute, hops []NextHopEntry) {
	if existing == nil || len(hops) == 0 {
		return
	}
	for _, hop := range hops {
		if hop.qualified {
			// #12308: a later block's statement for a gateway this route
			// already carries folds into that entry, not a second one.
			existing.NextHops = mergeQualifiedNextHop12308(existing.NextHops, hop)
			continue
		}
		existing.NextHops = mergeStaticNextHopEntry(existing.NextHops, hop)
	}
}

type staticRouteNextHopEffectiveKey struct {
	address       string
	interfaceName string
	preference    int
	metric        int
}

func staticRouteNextHopEffectiveKeyFor(route *StaticRoute, hop NextHopEntry) staticRouteNextHopEffectiveKey {
	preference := 5
	if route != nil {
		preference = route.Preference
	}
	if hop.HasPreference {
		preference = hop.Preference
	}
	metric := 0
	if hop.HasMetric && hop.Metric >= 0 && uint64(hop.Metric) <= uint64(^uint32(0)) {
		metric = hop.Metric
	}
	return staticRouteNextHopEffectiveKey{
		address: hop.Address, interfaceName: hop.Interface,
		preference: preference, metric: metric,
	}
}

// Distinct route sources can express the same effective next-hop with
// different syntax (for example, plain `next-hop` and qualified-next-hop at
// the route's preference). They are one forwarding member, not ECMP copies.
func appendStaticRouteNextHopsByEffectiveTier(existing, source *StaticRoute) {
	if existing == nil || source == nil || len(source.NextHops) == 0 {
		return
	}
	for _, hop := range source.NextHops {
		key := staticRouteNextHopEffectiveKeyFor(source, hop)
		duplicate := false
		for idx, prior := range existing.NextHops {
			if staticRouteNextHopEffectiveKeyFor(existing, prior) == key {
				if hop.Weight > 0 && existing.NextHops[idx].Weight == 0 {
					existing.NextHops[idx].Weight = hop.Weight
				}
				duplicate = true
				break
			}
		}
		if !duplicate {
			existing.NextHops = append(existing.NextHops, hop)
		}
	}
}

func dedupeStaticRouteNextHops(hops []NextHopEntry) []NextHopEntry {
	if len(hops) < 2 {
		return hops
	}
	unique := hops[:0]
	for _, hop := range hops {
		duplicate := false
		for _, prior := range unique {
			if prior == hop {
				duplicate = true
				break
			}
		}
		if !duplicate {
			unique = append(unique, hop)
		}
	}
	return unique
}

// mergeSameSpellingStaticRoute merges blocks with the same destination text
// using Junos block semantics. Distinct-spelling aliases are folded later by
// mergeStaticRouteIdentity. Competing next-table targets remain recorded
// because their ambiguity is independent of the route spelling.
func mergeSameSpellingStaticRoute(existing, route *StaticRoute) {
	if existing == nil || route == nil || existing == route {
		return
	}
	for _, target := range route.competingNextTableTargets {
		appendStaticRouteNextTableConflict(existing, target)
	}
	if existing.NextTable != "" && route.NextTable != "" &&
		existing.NextTable != route.NextTable {
		appendStaticRouteNextTableConflict(existing, existing.NextTable)
		appendStaticRouteNextTableConflict(existing, route.NextTable)
	}
	appendStaticRouteNextHopsDeduped(existing, route.NextHops)
	if route.Discard {
		existing.Discard = true
	}
	if route.Reject {
		existing.Reject = true
	}
	if route.NoInstall {
		existing.NoInstall = true
	}
	if route.HasPreference {
		existing.Preference = route.Preference
		existing.HasPreference = true
	}
	if len(route.Labels) > 0 {
		existing.Labels = append(existing.Labels, route.Labels...)
	}
	if len(route.invalidLabels) > 0 {
		existing.invalidLabels = append(existing.invalidLabels, route.invalidLabels...)
	}
	if route.NextTable != "" {
		existing.NextTable = route.NextTable
		existing.NextTableRaw = route.NextTableRaw
	}
}

func mergeStaticRouteIdentity(existing, route *StaticRoute) {
	if existing == nil || route == nil || existing == route {
		return
	}
	appendStaticRouteNoDispositionAliases(existing, route)
	appendStaticRouteDestinationAlias(existing, route.Destination)
	for _, alias := range route.destinationAliases {
		appendStaticRouteDestinationAlias(existing, alias)
	}
	for _, target := range route.competingNextTableTargets {
		appendStaticRouteNextTableConflict(existing, target)
	}
	if existing.NextTable != "" && route.NextTable != "" &&
		existing.NextTable != route.NextTable {
		appendStaticRouteNextTableConflict(existing, existing.NextTable)
		appendStaticRouteNextTableConflict(existing, route.NextTable)
	}
	noInstallConflict := existing.NoInstall != route.NoInstall || route.noInstallConflict
	if noInstallConflict {
		existing.noInstallConflict = true
	}
	existingExcluded := noInstallConflict && existing.NoInstall
	routeExcluded := noInstallConflict && route.NoInstall
	existingHasAction := !existingExcluded && (existing.Discard || existing.Reject || existing.NextTable != "")
	routeHasAction := !routeExcluded && (route.Discard || route.Reject || route.NextTable != "")
	nextHopless := len(existing.NextHops) == 0 && len(route.NextHops) == 0
	// Distinct spellings/collections are independent route sources. Stamp their
	// unqualified next-hops before route-level preference precedence can obscure
	// each source's effective distance. Same-spelling blocks are base-merged
	// before this function is called.
	if existing.Preference != route.Preference {
		for i := range existing.NextHops {
			if !existing.NextHops[i].HasPreference {
				existing.NextHops[i].Preference = existing.Preference
				existing.NextHops[i].HasPreference = true
			}
		}
		for i := range route.NextHops {
			if !route.NextHops[i].HasPreference {
				route.NextHops[i].Preference = route.Preference
				route.NextHops[i].HasPreference = true
			}
		}
	}
	switch {
	case existingExcluded && !routeExcluded:
		// The existing source is excluded. Replace all of its forwarding
		// state with the incoming installable source, not just its hops.
		existing.Discard = route.Discard
		existing.Reject = route.Reject
		existing.NextTable = route.NextTable
		existing.NextTableRaw = route.NextTableRaw
		existing.Preference = route.Preference
		existing.HasPreference = route.HasPreference
		existing.NextHops = existing.NextHops[:0]
		appendStaticRouteNextHopsByEffectiveTier(existing, route)
	case routeExcluded:
		// A no-install source contributes no actions, preference, or hops.
	default:
		appendStaticRouteNextHopsByEffectiveTier(existing, route)
		if route.Discard {
			existing.Discard = true
		}
		if route.Reject {
			existing.Reject = true
		}
	}
	// Strict validation rejects disagreement between independent sources.
	// Tolerant compilation keeps only forwarding state from installable
	// sources when their no-install intent disagrees.
	existing.NoInstall = existing.NoInstall && route.NoInstall
	if !existingExcluded && !routeExcluded {
		if nextHopless {
			switch {
			case existingHasAction && routeHasAction:
				if route.Preference < existing.Preference {
					existing.Preference = route.Preference
				}
			case routeHasAction:
				// Preference-only aliases do not lower a forwarding action's
				// route distance.
				existing.Preference = route.Preference
			case existingHasAction:
				// Keep the action-bearing source's preference.
			default:
				// No source carries a forwarding action, so neither preference
				// should alter a route that will be excluded from installation.
			}
			existing.HasPreference = existing.HasPreference || route.HasPreference
		} else if route.HasPreference {
			existing.Preference = route.Preference
			existing.HasPreference = true
		}
		if route.NextTable != "" {
			existing.NextTable = route.NextTable
			existing.NextTableRaw = route.NextTableRaw
		}
	}
}

// foldDistinctStaticRouteAliases folds only masked aliases. Same-spelling
// blocks have already been merged with Junos semantics by compileStaticRoutes.
func foldDistinctStaticRouteAliases(routes []*StaticRoute) []*StaticRoute {
	if routes == nil {
		return nil
	}
	byIdentity := make(map[string]int, len(routes))
	folded := make([]*StaticRoute, 0, len(routes))
	for _, route := range routes {
		if route == nil {
			folded = append(folded, nil)
			continue
		}
		key := staticRouteMergeKey(route.Destination)
		if !strings.HasPrefix(key, "v4\x00") && !strings.HasPrefix(key, "v6\x00") {
			folded = append(folded, route)
			continue
		}
		if idx, exists := byIdentity[key]; exists {
			mergeStaticRouteIdentity(folded[idx], route)
			continue
		}
		byIdentity[key] = len(folded)
		folded = append(folded, route)
	}
	return folded
}

// canonicalizeStaticRouteCollections folds aliases within and across bare
// static and rib inet6.0 route lists. The snapshot normalizes by destination
// family, so an IPv6 route in the bare list and its inet6.0 alias are one
// effective route. Cross-collection survivors are placed in the list matching
// their destination family, preserving consumers that use the list as a family
// tag. Separate routing-instance calls keep routes isolated by scope.
//
// Competing next-table targets and no-install disagreement are retained as
// compiler-only conflict metadata. Strict validation rejects these conflicts;
// tolerant loads warn and keep one deterministic route available to snapshots.
//
// Every source for both lists has compiled by now, so this is also where the
// #12308 qualified-next-hop merge window closes.
func canonicalizeStaticRouteCollections(
	staticRoutes, inet6Routes []*StaticRoute,
) ([]*StaticRoute, []*StaticRoute) {
	finalizeQualifiedNextHops12308(staticRoutes)
	finalizeQualifiedNextHops12308(inet6Routes)
	staticRoutes = foldDistinctStaticRouteAliases(staticRoutes)
	inet6Routes = foldDistinctStaticRouteAliases(inet6Routes)
	if len(staticRoutes) == 0 || len(inet6Routes) == 0 {
		return staticRoutes, inet6Routes
	}
	type candidate struct {
		route       *StaticRoute
		isInet6List bool
	}
	byIdentity := make(map[string]candidate)
	mergedStatic := make([]*StaticRoute, 0, len(staticRoutes))
	mergedInet6 := make([]*StaticRoute, 0, len(inet6Routes))

	add := func(routes []*StaticRoute, isInet6List bool) {
		for _, route := range routes {
			key := ""
			if route != nil {
				key = staticRouteMergeKey(route.Destination)
			}
			if !strings.HasPrefix(key, "v4\x00") && !strings.HasPrefix(key, "v6\x00") {
				if isInet6List {
					mergedInet6 = append(mergedInet6, route)
				} else {
					mergedStatic = append(mergedStatic, route)
				}
				continue
			}

			if prior, exists := byIdentity[key]; exists {
				if prior.route != route {
					mergeStaticRouteIdentity(prior.route, route)
				}
				if prior.isInet6List != isInet6List {
					destinationIsIPv6 := strings.HasPrefix(key, "v6\x00")
					if destinationIsIPv6 && !prior.isInet6List {
						for i, existing := range mergedStatic {
							if existing == prior.route {
								mergedStatic = append(mergedStatic[:i], mergedStatic[i+1:]...)
								break
							}
						}
						mergedInet6 = append(mergedInet6, prior.route)
						prior.isInet6List = true
						byIdentity[key] = prior
					}
				}
				continue
			}

			byIdentity[key] = candidate{route: route, isInet6List: isInet6List}
			if isInet6List {
				mergedInet6 = append(mergedInet6, route)
			} else {
				mergedStatic = append(mergedStatic, route)
			}
		}
	}
	add(staticRoutes, false)
	add(inet6Routes, true)
	return mergedStatic, mergedInet6
}

func canonicalizeStaticRoutesAcrossTables(cfg *Config) {
	if cfg == nil {
		return
	}
	cfg.RoutingOptions.StaticRoutes, cfg.RoutingOptions.Inet6StaticRoutes =
		canonicalizeStaticRouteCollections(
			cfg.RoutingOptions.StaticRoutes,
			cfg.RoutingOptions.Inet6StaticRoutes,
		)
	canonicalizeStaticRouteDestinationMasks(
		cfg.RoutingOptions.StaticRoutes, cfg.RoutingOptions.Inet6StaticRoutes)
	canonicalizeGenerateRoutesAcrossScopes(cfg)
	for _, ri := range cfg.RoutingInstances {
		if ri == nil {
			continue
		}
		ri.StaticRoutes, ri.Inet6StaticRoutes = canonicalizeStaticRouteCollections(
			ri.StaticRoutes, ri.Inet6StaticRoutes)
		canonicalizeStaticRouteDestinationMasks(ri.StaticRoutes, ri.Inet6StaticRoutes)
	}
}

// canonicalizeStaticRouteDestinationMasks writes each folded route's
// destination in the mask spelling every consumer parses (#12507).
//
// net.ParseCIDR accepts a zero-padded mask, so a padded destination compiles,
// but its consumers disagree: the userspace helper's ipnet parser reads "/08"
// and "/032" and refuses "/008" and "/0032" (CIDRMaskHelperRefusesPadding),
// while the netip-based ones — the FRR render belt, the #9820/#11421 family
// gate, the #11422 selector-coverage gate — refuse every padded mask. A "/08"
// route therefore reached the userspace FIB but not FRR or the kernel. Writing
// helper-supported padding canonically gives every consumer one spelling,
// including the next-table ip-rule applier and the userspace FIB row.
//
// Helper-refused padding is kept: strict commit rejects it
// (staticRouteHelperRefusedMaskSpellings), and a tolerant load publishes it so
// the helper fails the snapshot closed instead of dropping a discard route.
// The one exception is a route whose masked prefix was also authored in a
// spelling the helper parses: that spelling becomes the destination, so a
// redundant refused alias cannot take the route's merged next-hops with it.
//
// Every authored spelling other than the final destination stays in
// destinationAliases for diagnostics.
func canonicalizeStaticRouteDestinationMasks(routeLists ...[]*StaticRoute) {
	for _, routes := range routeLists {
		for _, route := range routes {
			canonicalizeStaticRouteDestinationMask(route)
		}
	}
}

func canonicalizeStaticRouteDestinationMask(route *StaticRoute) {
	if route == nil {
		return
	}
	canonicalizeMaskAliases(&route.Destination, &route.destinationAliases)
}

// --- generate routes (#15658) -------------------------------------------

// mergeGenerateRoute folds gr into routes by masked prefix (the same
// staticRouteMergeKey identity static routes use, so host-bit and
// helper-supported padded-mask spellings of one prefix are one route).
// First spelling wins for Prefix, Discard latches, first non-empty
// Policy wins (a later differing policy is dropped deterministically;
// strict commit rejects any surviving policy via #11456, so the choice
// never changes what installs), and last explicit Preference
// (HasPreference, #19270) wins (mirroring mergeSameSpellingStaticRoute).
// Malformed prefixes get no key and stay appended verbatim for the strict
// gates to name.
func mergeGenerateRoute(routes []*GenerateRoute, gr *GenerateRoute) []*GenerateRoute {
	if gr == nil {
		return routes
	}
	key := staticRouteMergeKey(gr.Prefix)
	if strings.HasPrefix(key, "v4\x00") || strings.HasPrefix(key, "v6\x00") {
		for _, existing := range routes {
			if existing == nil || staticRouteMergeKey(existing.Prefix) != key {
				continue
			}
			appendGenerateRoutePrefixAlias(existing, gr.Prefix)
			for _, alias := range gr.prefixAliases {
				appendGenerateRoutePrefixAlias(existing, alias)
			}
			existing.Discard = existing.Discard || gr.Discard
			if existing.Policy == "" {
				existing.Policy = gr.Policy
			}
			if gr.HasPreference {
				existing.Preference = gr.Preference
				existing.HasPreference = true
			}
			return routes
		}
	}
	return append(routes, gr)
}

// Thin wrapper over the shared appendMaskAlias (#17211); see
// cidr_mask_alias.go for the doctrine and the empty-string policy.
func appendGenerateRoutePrefixAlias(route *GenerateRoute, prefix string) {
	if route == nil {
		return
	}
	appendMaskAlias(route.Prefix, &route.prefixAliases, prefix)
}

// canonicalizeGenerateRoutes folds same-prefix generate routes that
// arrived in separate compileRoutingOptions invocations (multiple
// routing-options roots, per-instance scopes) and writes each surviving
// prefix in the helper-supported canonical mask spelling via the shared
// canonicalizeMaskAliases (#17211; #12507 doctrine): a "/08" generate
// route otherwise reaches the userspace FIB but not FRR's netip belt.
// Helper-refused padding ("/008") is kept verbatim — strict commit
// rejects it (generateRouteHelperRefusedMaskSpellings) and a tolerant
// load publishes it so the helper fails the snapshot closed — unless a
// folded alias the helper parses can take its place.
func canonicalizeGenerateRoutes(routes []*GenerateRoute) []*GenerateRoute {
	if routes == nil {
		return nil
	}
	folded := make([]*GenerateRoute, 0, len(routes))
	for _, gr := range routes {
		folded = mergeGenerateRoute(folded, gr)
	}
	for _, gr := range folded {
		canonicalizeGenerateRoutePrefix(gr)
	}
	return folded
}

func canonicalizeGenerateRoutePrefix(route *GenerateRoute) {
	if route == nil {
		return
	}
	canonicalizeMaskAliases(&route.Prefix, &route.prefixAliases)
}

// canonicalizeGenerateRoutesAcrossScopes applies canonicalizeGenerateRoutes
// to the global list and every routing instance. Called from
// canonicalizeStaticRoutesAcrossTables, after every routing-options root
// has compiled.
func canonicalizeGenerateRoutesAcrossScopes(cfg *Config) {
	if cfg == nil {
		return
	}
	cfg.RoutingOptions.GenerateRoutes = canonicalizeGenerateRoutes(cfg.RoutingOptions.GenerateRoutes)
	for _, ri := range cfg.RoutingInstances {
		if ri == nil {
			continue
		}
		ri.GenerateRoutes = canonicalizeGenerateRoutes(ri.GenerateRoutes)
	}
}

// compileStaticRoutes parses static route entries from a "static" node,
// appending to and returning the updated slice.
func compileStaticRoutes(staticNode *Node, existing []*StaticRoute) []*StaticRoute {
	// Same-spelling blocks retain Junos block semantics here. Distinct masked
	// aliases are folded after all routing-options roots have been compiled.
	destIdx := make(map[string]int)
	for i, sr := range existing {
		destIdx[sr.Destination] = i
	}

	for _, routeInst := range namedInstances(staticNode.FindChildren("route")) {
		route := &StaticRoute{
			Destination: routeInst.name,
			Preference:  5, // default
		}

		// Handle inline keys: "route ::/0 next-hop 2001:db8::1" has all in Keys
		if len(routeInst.node.Children) == 0 && len(routeInst.node.Keys) > 2 {
			for i := 2; i < len(routeInst.node.Keys); i++ {
				switch routeInst.node.Keys[i] {
				case "next-hop":
					// Absorb a collapsed bracket list `next-hop [ a b ]` in the
					// fully-inline form: consume consecutive gateway tokens
					// until the next route keyword, installing each as an
					// equal-cost next-hop (#3872).
					var addrs []string
					for i+1 < len(routeInst.node.Keys) && !isRouteInlineKeyword(routeInst.node.Keys[i+1]) {
						i++
						addrs = append(addrs, routeInst.node.Keys[i])
					}
					// A single-gateway next-hop may carry a trailing `interface
					// <if>` egress modifier (#3881). In the fully-inline route-keys
					// form (`route <dst> next-hop fe80::1 interface reth0.50` — no
					// braces) `interface` is a route keyword, so the gateway run
					// above stops before it; without this the modifier is dropped.
					// For an IPv6 link-local next-hop the egress interface is
					// REQUIRED (a link-local gateway is unresolvable without it).
					// `interface <if>` applies to the preceding gateways, or
					// creates an interface-only next-hop when there are none.
					// A lone `interface` without a value remains a gateway.
					iface := ""
					weight := 0
					for i+2 < len(routeInst.node.Keys) {
						kw := routeInst.node.Keys[i+1]
						val := routeInst.node.Keys[i+2]
						if kw == "interface" {
							iface = val
							i += 2
						} else if kw == "weight" {
							if w, ok := parseStaticNextHopWeight(val); ok {
								weight = w
							}
							i += 2
						} else {
							break
						}
					}
					if len(addrs) == 0 && iface != "" {
						route.NextHops = mergeStaticNextHopEntry(route.NextHops, applyStaticNextHopWeight(NextHopEntry{Interface: iface}, weight))
					}
					for _, a := range addrs {
						route.NextHops = mergeStaticNextHopEntry(route.NextHops, applyStaticNextHopWeight(staticNextHopEntry(a, iface), weight))
					}
				case "next-table":
					if i+1 < len(routeInst.node.Keys) {
						i++
						setStaticRouteNextTable(route, routeInst.node.Keys[i])
					}
				case "qualified-next-hop":
					if i+1 < len(routeInst.node.Keys) {
						i++
						nh := NextHopEntry{Address: routeInst.node.Keys[i]}
						// Consume trailing modifiers in the fully-inline form:
						// "qualified-next-hop <gw> interface <if> preference <n>
						// metric <m>" (#3871). Each modifier carries its own
						// per-next-hop preference/metric — the floating backup's
						// admin distance — never folded into the route level.
						for i+2 < len(routeInst.node.Keys) {
							kw := routeInst.node.Keys[i+1]
							val := routeInst.node.Keys[i+2]
							consumed := true
							switch kw {
							case "interface":
								nh.Interface = val
							case "preference":
								if n, err := strconv.Atoi(val); err == nil {
									nh.Preference = n
									nh.HasPreference = true
								}
							case "metric":
								if n, err := strconv.Atoi(val); err == nil {
									nh.Metric = n
									nh.HasMetric = true
								}
							case "weight":
								if w, ok := parseStaticNextHopWeight(val); ok {
									nh.Weight = w
								}
							default:
								consumed = false
							}
							if !consumed {
								break
							}
							i += 2
						}
						route.NextHops = mergeQualifiedNextHop12308(route.NextHops, nh)
					}
				case "no-install":
					route.NoInstall = true
				case "discard":
					route.Discard = true
				case "reject":
					route.Reject = true
				case "label":
					for i+1 < len(routeInst.node.Keys) && !isRouteInlineKeyword(routeInst.node.Keys[i+1]) {
						i++
						tok := routeInst.node.Keys[i]
						if lbl, err := parseMPLSImpositionLabelToken(tok); err == nil {
							route.Labels = append(route.Labels, lbl)
						} else {
							route.invalidLabels = append(route.invalidLabels, tok)
						}
					}
				case "preference":
					if i+1 < len(routeInst.node.Keys) {
						i++
						if n, err := strconv.Atoi(routeInst.node.Keys[i]); err == nil {
							route.Preference = n
							route.HasPreference = true
						}
					}
				}
			}
		}

		// Handle children (hierarchical syntax)
		// #19200: expand a lenient-path packed or nested scalar leaf run
		// (`next-table -> preference`, etc.) while leaving multi/container
		// children (`next-hop`, `qualified-next-hop`) untouched.
		for _, prop := range expandResolvingRuns9792(routeInst.node.Children, staticRouteSchema9792()) {
			switch prop.Name() {
			case "next-hop":
				// #3872: `next-hop [ gw1 gw2 ]` is canonical Junos ECMP — the
				// bracket list collapses onto Keys=["next-hop", gw1, gw2, ...]
				// in both AST shapes (multi leaf). Read EVERY gateway and
				// install each as an equal-cost next-hop; reading only Keys[1]
				// silently dropped all but the first. A single-gateway form may
				// carry an `interface <if>` modifier (IPv6 link-local), inline
				// on the keys (`next-hop fe80::1 interface reth0.50`) or as a
				// child node — that egress interface applies to the gateway(s).
				var addrs []string
				iface := ""
				weight := 0
				// Compact inline normalization can leave a route-level
				// `no-install` token in the next-hop leaf's packed keys. Keep
				// that option out of the gateway list and apply it to the route.
				for j := 1; j < len(prop.Keys); j++ {
					if prop.Keys[j] == "no-install" {
						route.NoInstall = true
						continue
					}
					if prop.Keys[j] == "interface" && j+1 < len(prop.Keys) {
						iface = prop.Keys[j+1]
						j++
						continue
					}
					if prop.Keys[j] == "weight" && j+1 < len(prop.Keys) {
						if w, ok := parseStaticNextHopWeight(prop.Keys[j+1]); ok {
							weight = w
						}
						j++
						continue
					}
					// #15777: fused route-level clauses (`preference`,
					// `next-table`, `discard`, ...) packed onto this leaf
					// are not gateways. Apply them to the route instead.
					if isFusedRouteTailKeyword15777(prop.Keys[j]) {
						applyFusedRouteTail15777(route, prop.Keys[j:])
						break
					}
					addrs = append(addrs, prop.Keys[j])
				}
				// Child interface (hierarchical + flat-set container shapes),
				// and #6564: the INVERSE shape, where the gateway itself is a
				// CHILD rather than a trailing key —
				// `next-hop { 192.168.1.1; }`. The pre-#6564 loop recognised
				// only the `interface` modifier here, so that block compiled to
				// ZERO next-hops. staticRouteDispositionConflict rejects only
				// TWO or more dispositions, never zero, so the route committed
				// clean and then rendered nothing into FRR — a silently missing
				// route rather than a refused config.
				for _, child := range expandRun9235(prop, staticNextHopSchema19587()).Children {
					switch child.Name() {
					case "interface":
						iface = nodeVal(child)
						continue
					case "weight":
						if w, ok := parseStaticNextHopWeight(nodeVal(child)); ok {
							weight = w
						}
						continue
					case "no-install":
						route.NoInstall = true
						continue
					}
					for _, k := range child.Keys {
						if k != "" {
							addrs = append(addrs, k)
						}
					}
				}
				if len(addrs) == 0 && iface != "" {
					// interface-only next-hop (unnumbered) — keep one entry.
					route.NextHops = mergeStaticNextHopEntry(route.NextHops, applyStaticNextHopWeight(NextHopEntry{Interface: iface}, weight))
				}
				for _, a := range addrs {
					route.NextHops = mergeStaticNextHopEntry(route.NextHops, applyStaticNextHopWeight(staticNextHopEntry(a, iface), weight))
				}
			case "no-install":
				route.NoInstall = true
			case "discard":
				route.Discard = true
			case "reject":
				route.Reject = true
			case "label":
				labels, bad := parseStaticRouteLabels(prop)
				route.Labels = append(route.Labels, labels...)
				route.invalidLabels = append(route.invalidLabels, bad...)
			case "preference":
				if v := nodeVal(prop); v != "" {
					if n, err := strconv.Atoi(v); err == nil {
						route.Preference = n
						route.HasPreference = true
					}
				}
			case "qualified-next-hop":
				// A qualified-next-hop is a FLOATING backup: it carries its own
				// preference (admin distance) and optional metric, kept
				// PER-next-hop rather than folded into the route-level
				// Preference (#3871). preference/metric/interface arrive as
				// nested children (canonical separate `set` lines and the
				// hierarchical brace form) or as inline keys (single-line block
				// parse), so read both shapes.
				nh := NextHopEntry{}
				nh.Address = nodeVal(prop)
				// Inline keys: "qualified-next-hop <gw> interface <if> preference <n> metric <m>".
				for j := 2; j+1 < len(prop.Keys); j++ {
					switch prop.Keys[j] {
					case "interface":
						nh.Interface = prop.Keys[j+1]
					case "preference":
						if n, err := strconv.Atoi(prop.Keys[j+1]); err == nil {
							nh.Preference = n
							nh.HasPreference = true
						}
					case "metric":
						if n, err := strconv.Atoi(prop.Keys[j+1]); err == nil {
							nh.Metric = n
							nh.HasMetric = true
						}
					case "weight":
						if w, ok := parseStaticNextHopWeight(prop.Keys[j+1]); ok {
							nh.Weight = w
						}
					}
				}
				// Child nodes (flat-set separate lines + hierarchical brace form).
				//
				// #9235: a flat `qualified-next-hop <gw> interface <if> metric <m>`
				// whose tokens did NOT all land on this node's Keys arrives as a
				// nested chain ([interface <if>] > [metric <m>]), so FindChild
				// found `interface` and missed `metric`. A floating backup's METRIC
				// is what orders two equal-preference backups, so losing it
				// silently reorders failover. Lenient path only.
				qnh := expandRun9235(prop, staticQualifiedNextHopSchema9235())
				if ifNode := qnh.FindChild("interface"); ifNode != nil {
					nh.Interface = nodeVal(ifNode)
				}
				if pNode := qnh.FindChild("preference"); pNode != nil {
					if n, err := strconv.Atoi(nodeVal(pNode)); err == nil {
						nh.Preference = n
						nh.HasPreference = true
					}
				}
				if mNode := qnh.FindChild("metric"); mNode != nil {
					if n, err := strconv.Atoi(nodeVal(mNode)); err == nil {
						nh.Metric = n
						nh.HasMetric = true
					}
				}
				if wNode := qnh.FindChild("weight"); wNode != nil {
					if w, ok := parseStaticNextHopWeight(nodeVal(wNode)); ok {
						nh.Weight = w
					}
				}
				// #12308: fold into the entry this gateway already has. A
				// bare leaf and a modifier block are separate nodes for one
				// gateway, even when authored with flat `set`.
				route.NextHops = mergeQualifiedNextHop12308(route.NextHops, nh)
			case "next-table":
				if v := nodeVal(prop); v != "" {
					setStaticRouteNextTable(route, v)
				}
			}
		}

		// Fold only same-spelling blocks at this stage. Masked aliases are
		// independent sources and are stamped after all collections are parsed.
		route.NextHops = dedupeStaticRouteNextHops(route.NextHops)
		if idx, exists := destIdx[route.Destination]; exists {
			mergeSameSpellingStaticRoute(existing[idx], route)
		} else {
			destIdx[route.Destination] = len(existing)
			existing = append(existing, route)
		}
	}
	return existing
}

// isFusedRouteTailKeyword15777 reports whether tok begins a route-level
// clause fused onto a preceding next-hop leaf (#15777). `qualified-next-hop`
// is absent: that tail is split by the packed-QNH normalizer, and a residual
// fused QNH is rejected by validateStaticRouteQNHTails12813.
func isFusedRouteTailKeyword15777(tok string) bool {
	switch tok {
	case "preference", "metric", "next-table", "discard", "reject", "label":
		return true
	}
	return false
}

// applyFusedRouteTail15777 applies route-level clauses fused onto a
// next-hop leaf (`next-hop <gw> preference <n> discard ...`) to route.
func applyFusedRouteTail15777(route *StaticRoute, keys []string) {
	for j := 0; j < len(keys); j++ {
		switch keys[j] {
		case "preference":
			if j+1 < len(keys) {
				if n, err := strconv.Atoi(keys[j+1]); err == nil {
					route.Preference = n
					route.HasPreference = true
				}
				j++
			}
		case "next-table":
			if j+1 < len(keys) {
				setStaticRouteNextTable(route, keys[j+1])
				j++
			}
		case "label":
			for j+1 < len(keys) && !isRouteInlineKeyword(keys[j+1]) {
				j++
				tok := keys[j]
				if lbl, err := parseMPLSImpositionLabelToken(tok); err == nil {
					route.Labels = append(route.Labels, lbl)
				} else {
					route.invalidLabels = append(route.invalidLabels, tok)
				}
			}
		case "discard":
			route.Discard = true
		case "reject":
			route.Reject = true
		case "no-install":
			route.NoInstall = true
		default:
			return
		}
	}
}

// parseNextTableSuffix splits a Junos next-table value into its routing
// instance name and its trailing ".inet[6].N" table suffix. The separator
// is the LAST ".inet" occurrence (#5632: a dotted instance name such as
// "a.inet.b" contains ".inet" itself; its table is "a.inet.b.inet.0").
// A value with no ".inet" at all is a bare instance name (hasSuffix=false)
// — accepted historically and constructed directly by internal consumers,
// so it carries no family/index claim to validate. Any other return has
// the raw suffix preserved verbatim so callers can distinguish the valid
// unicast suffixes (".inet.0" / ".inet6.0") from a wrong family, a nonzero
// index (e.g. Junos inet.2, the RPF table), or malformed trailing garbage
// that must not be silently discarded (#15201).
func parseNextTableSuffix(table string) (instance, suffix string, hasSuffix bool) {
	if idx := strings.LastIndex(table, ".inet"); idx > 0 {
		return table[:idx], table[idx:], true
	}
	return table, "", false
}

// parseNextTableInstance extracts the routing instance name from a Junos
// next-table value like "Comcast-GigabitPro.inet.0" → "Comcast-GigabitPro".
func parseNextTableInstance(table string) string {
	instance, _, _ := parseNextTableSuffix(table)
	return instance
}

func compileRoutingInstances(node *Node, cfg *Config, opts compileOpts) error {
	// Assign each routing-instance a STABLE kernel routing table id derived from
	// its NAME (#3855), never a positional counter. Positional assignment
	// (100, 101, … by config order) renumbered every survivor after a deleted
	// or reordered instance, so pkg/routing/vrf.go saw a stale table id on an
	// UNTOUCHED VRF and deleted+recreated its live device — a forwarding outage
	// on an unrelated VRF, on both HA nodes. A name-hashed id is invariant under
	// add/remove/reorder of siblings. See StableRoutingInstanceTableID.
	for _, child := range node.Children {
		if len(child.Keys) == 0 {
			continue
		}
		// #9657: an apply statement is not an instance. Expansion strips only
		// apply-groups, so an apply-groups-except or apply-macro reached this
		// loop and became a routing instance and a VRF named after the keyword.
		// The #3855 collision scan skips the same statements.
		if isApplyStatementNode(child) {
			continue
		}
		// #8787: a brace-elided instance is a LEAF, and skipping it dropped
		// the ENTIRE routing instance rather than one property:
		//
		//	routing-instances { ri1 { instance-type forwarding; } }  -> 1 instance
		//	routing-instances { ri1 instance-type forwarding; }      -> 0 instances
		//
		// on a commit reporting success. The harmful direction is `forwarding`:
		// InstanceType == "forwarding" is what makes the daemon SKIP VRF
		// creation, so a dropped value creates a VRF the operator asked NOT to
		// have and moves interfaces into it.
		//
		// The #8690 normalizer's scoped fold cannot reach this site: its pair
		// would be ("ri1", "instance-type"), the operator's INSTANCE NAME, and no
		// scope entry can name it. Since #9620 that normalizer rewrites the elided
		// instance into its braced shape anyway (normalizeElidedRoutingInstance9620),
		// before group expansion and SchemaValidate, so this loop reads only
		// `ri1 { ... }`. Reading the Keys run here instead, after both, compiled an
		// elided body that validation and expansion had never seen.
		//
		// A bare `routing-instances { ri1; }` carries no properties and is
		// still skipped.
		if child.IsLeaf && len(child.Keys) < 2 {
			continue
		}
		instanceName := child.Keys[0]
		ri := &RoutingInstanceConfig{
			Name:    instanceName,
			TableID: StableRoutingInstanceTableID(instanceName),
		}

		for _, prop := range expandResolvingRuns9792(child.Children, routingInstanceSchema9792()) { // #9792: expand a lenient-path packed run (#9235).
			switch prop.Name() {
			case "description":
				ri.Description = nodeVal(prop)
			case "instance-type":
				ri.InstanceType = nodeVal(prop)
				// #9814 round 2: mark authored presence even when the value
				// is empty, so the strict gate can tell explicitly-EMPTY
				// (malformed, incl. a stray hoisted by #9792 that overwrote
				// a valid value) from genuinely OMITTED (silent VRF).
				ri.instanceTypeExplicit9814 = true
			case "vrf-target", "vrf-table-label", "route-distinguisher":
				// #9814: accepted and inert, by the deliberate #9323 decision —
				// say so #9374-style on BOTH paths rather than compiling to
				// nothing in silence. Never rejected: Junos L3VPN configs
				// migrated as-is carry these, and they boot and forward today.
				// Keyword-only, per occurrence (repeats with distinct values
				// are legitimate Junos; values are shape-complex — bracket
				// lists, block forms, multi-token — and the inert STATEMENT
				// is the actionable signal). prop.Name() matches every shape
				// including the valueless flag and `vrf-target { ...; }`.
				cfg.Warnings = append(cfg.Warnings, fmt.Sprintf(
					"routing-instance %q %s is ACCEPTED but NOT APPLIED: xpf compiles "+
						"no BGP/MPLS VPN state from it — the statement is stored and "+
						"displayed but configures nothing (#9814)",
					instanceName, prop.Name()))
			case "interface":
				// Multi-value leaf (#3904): `interface [ i1 i2 ]` collapses
				// onto Keys[1:] (this is an opaque implicit leaf) and/or child
				// nodes in both AST shapes. Read EVERY interface via
				// firewallMatchValues; the prior nodeVal(prop) read kept only
				// the first, stranding the remaining ports OUTSIDE the routing-
				// instance (they stayed in the default table — a VRF isolation
				// break).
				ri.Interfaces = append(ri.Interfaces, firewallMatchValues(prop)...)
			case "routing-options":
				var ro RoutingOptionsConfig
				if err := compileRoutingOptions(prop, &ro, instanceName, &cfg.Warnings); err != nil {
					return fmt.Errorf("instance %s routing-options: %w", instanceName, err)
				}
				ri.StaticRoutes = ro.StaticRoutes
				ri.Inet6StaticRoutes = ro.Inet6StaticRoutes
				// #7512: carried explicitly — this copy is field-by-field, so a
				// VRF's dropped ribs are unreported unless named here.
				ri.UnhandledRibs = ro.UnhandledRibs
				// #3870: capture the instance-level autonomous-system so a
				// per-instance BGP that omits local-as can inherit it (falling
				// back to the global routing-options AS in resolveBGPAutonomousSystem).
				ri.AutonomousSystem = ro.AutonomousSystem
				// #11782: carry the remaining parsed per-instance routing-options
				// fields too. These are separate slots rather than global
				// RoutingOptionsConfig state; omitting one here silently discarded
				// the successfully compiled stanza when `ro` went out of scope.
				ri.GenerateRoutes = ro.GenerateRoutes
				ri.RibGroups = ro.RibGroups
				ri.ForwardingTableExport = ro.ForwardingTableExport
				ri.ForwardingTableExports = ro.ForwardingTableExports
				if ro.InterfaceRoutesRibGroup != "" {
					ri.InterfaceRoutesRibGroup = ro.InterfaceRoutesRibGroup
				}
				if ro.InterfaceRoutesRibGroupV6 != "" {
					ri.InterfaceRoutesRibGroupV6 = ro.InterfaceRoutesRibGroupV6
				}
			case "interface-routes":
				// #15659: Junos-canonical direct placement under the instance.
				// The schema and #9323 gate admit it, but previously no case
				// read it, so the selector silently vanished. Reuse the same
				// helper as routing-options; non-empty-only writes keep a
				// direct selector from being erased by an empty nested slot
				// (and vice versa) regardless of stanza order.
				var direct RoutingOptionsConfig
				direct.InterfaceRoutesRibGroup = ri.InterfaceRoutesRibGroup
				direct.InterfaceRoutesRibGroupV6 = ri.InterfaceRoutesRibGroupV6
				// prop is the interface-routes node itself.
				compileInterfaceRoutesRibGroupFromNode(prop, &direct)
				ri.InterfaceRoutesRibGroup = direct.InterfaceRoutesRibGroup
				ri.InterfaceRoutesRibGroupV6 = direct.InterfaceRoutesRibGroupV6
			case "protocols":
				var proto ProtocolsConfig
				if err := compileProtocols(prop, &proto, opts, &cfg.Warnings); err != nil {
					return fmt.Errorf("instance %s protocols: %w", instanceName, err)
				}
				ri.OSPF = proto.OSPF
				ri.OSPFv3 = proto.OSPFv3
				ri.BGP = proto.BGP
				ri.RIP = proto.RIP
				ri.ISIS = proto.ISIS
				// #9374: whatever compileProtocols built that is NOT copied
				// above goes out of scope with `proto`. Say so, rather than
				// letting the stanza compile to nothing in silence.
				cfg.Warnings = append(cfg.Warnings,
					inertPerInstanceProtocolWarnings9374(instanceName, prop)...)
			}
		}

		cfg.RoutingInstances = append(cfg.RoutingInstances, ri)
	}

	// #9622: a routing instance named for a daemon-reserved VRF (the management
	// VRF) never reaches the daemon. The strict commit gate
	// (validateReservedRoutingInstanceNamesAST) rejects it outright; on a lenient
	// path (tolerant load / peer-sync / a config an older binary persisted) drop
	// it here, so the daemon never plans a second vrf-mgmt with a different table.
	// This runs BEFORE the #3855 collision pass below, and the AST table-id gate
	// leaves reserved names out of its union to match, so a reserved instance
	// never claims a table or displaces an instance that shares its hash.
	if len(cfg.RoutingInstances) > 0 {
		kept := cfg.RoutingInstances[:0]
		for _, ri := range cfg.RoutingInstances {
			if IsReservedRoutingInstanceName(ri.Name) {
				cfg.Warnings = append(cfg.Warnings, fmt.Sprintf(
					"routing-instance %q QUARANTINED: the name is reserved for %s — no VRF created,"+
						" its members are not bound and its routes are not programmed until it is renamed (#9622)",
					ri.Name, reservedRoutingInstanceNames[ri.Name]))
				// #9956 F-032: record the evictee for the snapshot builders
				// (APPEND — the #11391 and #3855 passes below append their own).
				cfg.QuarantinedRoutingInstances = append(cfg.QuarantinedRoutingInstances, ri)
				continue
			}
			kept = append(kept, ri)
		}
		cfg.RoutingInstances = kept
	}
	// #11391: the runtime creates vrf-<name> without canonicalizing a VRF
	// routing-instance name. Forwarding instances do not create that device and
	// therefore remain active regardless of whether the derived name is valid.
	// Quarantine an uncreatable VRF before the #3855 table-id pass so it cannot
	// claim or displace a table.
	if len(cfg.RoutingInstances) > 0 {
		kept := cfg.RoutingInstances[:0]
		for _, ri := range cfg.RoutingInstances {
			if ri.InstanceType == "forwarding" {
				kept = append(kept, ri)
				continue
			}
			deviceName, reason := routingInstanceVRFDeviceNameIssue(ri.Name)
			if reason != "" {
				cfg.Warnings = append(cfg.Warnings, fmt.Sprintf(
					"routing-instance %q QUARANTINED: derived Linux VRF device name %q is invalid: %s — "+
						"no VRF created, its members are not bound and its routes are not programmed until the name is fixed (#11391)",
					ri.Name, deviceName, reason))
				// #9956 F-032: record the evictee for the snapshot builders.
				cfg.QuarantinedRoutingInstances = append(cfg.QuarantinedRoutingInstances, ri)
				continue
			}
			kept = append(kept, ri)
		}
		cfg.RoutingInstances = kept
	}

	// #3855: enforce the never-share-a-table invariant. StableRoutingInstanceTableID
	// folds into a 900k-slot reserved band so a collision is astronomically
	// rare, and the strict commit gate (validateRoutingInstanceTableIDCollisionAST)
	// rejects one outright — but if we are reached on a lenient path (tolerant
	// load / peer-sync / a config a pre-#3855 binary persisted) with two names
	// folding to the same kernel table, DROP the later-sorting instance rather
	// than let two vrf-<name> devices bind the same table (a cross-VRF route
	// leak). This is the runtime half of #3719's zone quarantine, ported to
	// routing-instance tables; the decision matches QuarantinedRoutingInstanceNames
	// exactly so both HA nodes drop the identical instance.
	if len(cfg.RoutingInstances) > 1 {
		names := make([]string, 0, len(cfg.RoutingInstances))
		for _, ri := range cfg.RoutingInstances {
			names = append(names, ri.Name)
		}
		if quarantined := QuarantinedRoutingInstanceNames(names); len(quarantined) > 0 {
			kept := cfg.RoutingInstances[:0]
			for _, ri := range cfg.RoutingInstances {
				if _, drop := quarantined[ri.Name]; drop {
					cfg.Warnings = append(cfg.Warnings, fmt.Sprintf(
						"routing-instance %q QUARANTINED: its stable table id %d collides with"+
							" another instance's — no VRF created, its routes and inter-VRF"+
							" leaks are not programmed until one instance is renamed (#3855)",
						ri.Name, ri.TableID))
					// #9956 F-032: record the evictee for the snapshot builders
					// (APPEND — the #9622 and #11391 passes above appended their own.)
					cfg.QuarantinedRoutingInstances = append(cfg.QuarantinedRoutingInstances, ri)
					continue
				}
				kept = append(kept, ri)
			}
			cfg.RoutingInstances = kept
		}
	}
	return nil
}

// resolveBGPAutonomousSystem fills a BGP local-AS from `routing-options
// autonomous-system` when `protocols bgp local-as` was not set (#3870).
//
// Junos accepts the BGP AS at TWO hierarchy points: the global
// `routing-options autonomous-system <N>` (the canonical vSRX placement) and
// the more specific `protocols bgp local-as <N>` override. The FRR renderer
// gates `router bgp` on BGPConfig.LocalAS > 0 (policy_render.go), and only
// `local-as` populated LocalAS — so a config that set the AS only at
// routing-options rendered NO `router bgp` block at all, silently. This
// resolves the Junos precedence into LocalAS after the whole tree is compiled
// (routing-options and protocols may appear in either order under the root):
// local-as wins if present, else the global autonomous-system. Per-instance
// BGP inherits the instance's own routing-options autonomous-system if set,
// else the global one. Must run AFTER both compileRoutingOptions and
// compileProtocols/compileRoutingInstances have populated cfg.
func resolveBGPAutonomousSystem(cfg *Config) {
	globalAS := cfg.RoutingOptions.AutonomousSystem
	if bgp := cfg.Protocols.BGP; bgp != nil && bgp.LocalAS == 0 && globalAS > 0 {
		bgp.LocalAS = globalAS
	}
	for _, ri := range cfg.RoutingInstances {
		if ri.BGP == nil || ri.BGP.LocalAS != 0 {
			continue
		}
		as := ri.AutonomousSystem // instance-level override
		if as == 0 {
			as = globalAS // inherit the global autonomous-system
		}
		if as > 0 {
			ri.BGP.LocalAS = as
		}
	}
}

// resolveBGPGroupType16567 supplies omitted internal-group peer ASes only
// after router-AS resolution and all group/neighbor overrides (#16567).
// Explicit peer-as, including an invalid value parsed as zero, is untouched.
func resolveBGPGroupType16567(cfg *Config) {
	if cfg == nil {
		return
	}
	fill := func(bgp *BGPConfig) {
		if bgp == nil {
			return
		}
		for _, n := range bgp.Neighbors {
			if n == nil || n.GroupType != "internal" || n.PeerAS != 0 || n.peerASConfigured {
				continue
			}
			if eff := BGPNeighborEffectiveLocalAS15663(bgp.LocalAS, n); eff != 0 {
				n.PeerAS = eff
			}
		}
	}
	fill(cfg.Protocols.BGP)
	for _, ri := range cfg.RoutingInstances {
		if ri != nil {
			fill(ri.BGP)
		}
	}
}

// resolveRoutingOptionsRouterID fills empty protocol router-ids from the
// global Junos `routing-options router-id` default. Explicit protocol-level
// values take precedence. Run after the full tree is compiled because the
// routing-options and protocols sections can appear in either order.
func resolveRoutingOptionsRouterID(cfg *Config) {
	if cfg == nil || cfg.RoutingOptions.routerID == "" {
		return
	}
	routerID := cfg.RoutingOptions.routerID
	inherit := func(ospf *OSPFConfig, ospfv3 *OSPFv3Config, bgp *BGPConfig) {
		if ospf != nil && ospf.RouterID == "" {
			ospf.RouterID = routerID
		}
		if ospfv3 != nil && ospfv3.RouterID == "" {
			ospfv3.RouterID = routerID
		}
		if bgp != nil && bgp.RouterID == "" {
			bgp.RouterID = routerID
		}
	}
	inherit(cfg.Protocols.OSPF, cfg.Protocols.OSPFv3, cfg.Protocols.BGP)
	for _, ri := range cfg.RoutingInstances {
		if ri != nil {
			inherit(ri.OSPF, ri.OSPFv3, ri.BGP)
		}
	}
}

func compilePolicyOptions(node *Node, po *PolicyOptionsConfig) error {
	if po.PrefixLists == nil {
		po.PrefixLists = make(map[string]*PrefixList)
	}
	if po.Communities == nil {
		po.Communities = make(map[string]*CommunityDef)
	}
	if po.PolicyStatements == nil {
		po.PolicyStatements = make(map[string]*PolicyStatement)
	}

	// Parse prefix-lists. A named prefix-list may be defined across multiple
	// separate blocks (two `prefix-list NAME { ... }` braces, or two
	// `set policy-options prefix-list NAME ...` groups). Reuse the existing
	// map entry and append so later blocks MERGE into the earlier ones rather
	// than overwriting them — mirroring the community loop below (#2641).
	for _, inst := range namedInstances(node.FindChildren("prefix-list")) {
		pl := po.PrefixLists[inst.name]
		if pl == nil {
			pl = &PrefixList{Name: inst.name}
			po.PrefixLists[inst.name] = pl
		}
		// Read EVERY prefix entry. A prefix-list body may carry its prefixes as
		// distinct sibling children (one `set ... prefix-list NAME <p>` per line,
		// or a brace block with one `<p>;` per line — each child then holds a
		// single prefix in Keys[0]) OR, via the bracketed-list form
		// `set ... prefix-list NAME [ p1 p2 p3 ]`, collapsed onto a SINGLE child
		// node's Keys (the lexer strips `[`/`]` and packs every token onto one
		// leaf — the #2419/#3842 dual-shape class). Read the FULL Keys slice of
		// each child, not just Keys[0]; the prior `entry.Keys[0]`-only read kept
		// just the FIRST prefix of a bracketed list and silently dropped the
		// rest → an under-populated prefix-list (route-filter / firewall-filter /
		// dynamic address group matched a partial prefix set) (#3996).
		// #6564: the COMPACT-LEAF spelling `prefix-list PL 10.0.0.0/8;` is a
		// single leaf, Keys=["prefix-list","PL","10.0.0.0/8"], with NO children
		// at all — namedInstances takes Keys[1] as the name and hands back the
		// same node, so the Children loop below saw nothing and the list
		// compiled NAMED but EMPTY. A filter term scoped by it then silently
		// stopped matching, on a config that committed clean. Read the
		// instance node's own trailing keys as well as its children.
		// #7568: take the tail relative to the instance NAME, not a fixed
		// index. namedInstances returns two node shapes and the tail starts
		// at a different offset in each (see instanceValueTail). Reading
		// Keys[2:] unconditionally PANICKED on the block spelling
		// `prefix-list { NAME; }`, and a bare length guard silently drops the
		// prefix in `prefix-list { NAME 10.0.0.0/8; }` — compiling the list
		// NAMED BUT EMPTY, which is the #6564 defect in the other shape.
		for _, p := range instanceValueTail(inst.node, inst.name) {
			if p != "" {
				pl.Prefixes = append(pl.Prefixes, p)
			}
		}
		for _, entry := range inst.node.Children {
			for _, p := range entry.Keys {
				if p != "" {
					pl.Prefixes = append(pl.Prefixes, p)
				}
			}
		}
	}

	// Parse community definitions
	for _, inst := range namedInstances(node.FindChildren("community")) {
		cd := po.Communities[inst.name]
		if cd == nil {
			cd = &CommunityDef{Name: inst.name}
			po.Communities[inst.name] = cd
		}
		for _, entry := range inst.node.Children {
			if entry.Name() == "members" {
				// Multi-value leaf (#2587): `members [ c1 c2 ]` (and a
				// hierarchical block) collapses onto entry.Keys[1:] and/or
				// entry.Children. Read ALL via the firewallMatchValues SSOT;
				// the prior nodeVal-only read kept just the first community.
				cd.Members = append(cd.Members, firewallMatchValues(entry)...)
			}
		}
		// Compact members values can follow the community name on the same
		// instance node in either namedInstances AST shape.
		tail := instanceValueTail(inst.node, inst.name)
		if len(tail) >= 2 && tail[0] == "members" {
			cd.Members = append(cd.Members, tail[1:]...)
		}
	}

	// Parse AS-path definitions
	if po.ASPaths == nil {
		po.ASPaths = make(map[string]*ASPathDef)
	}
	for _, child := range node.FindChildren("as-path") {
		if len(child.Keys) < 2 {
			continue
		}
		// Keys=["as-path", NAME, REGEX-TOKEN...]. The `policy-options
		// as-path` schema node is `args: 2, multi: true`, so the regex is
		// the whole trailing token run, not one key: a QUOTED regex
		// (`as-path AP1 ".* 65000 .*"`) is one lexer string token and
		// arrives whole in Keys[2], while the UNQUOTED spelling of the
		// same value arrives as Keys[2:] = [".*" "65000" ".*"]. The prior
		// `Regex: child.Keys[2]` read kept only the FIRST token, so the
		// unquoted spelling compiled `.* 65000 .*` to `.*` — the
		// whole-path wildcard — and a `from as-path AP1; then accept`
		// term built on it accepted EVERY BGP path (#6686). Reproduced in
		// BOTH spellings (flat `set` and a hierarchical brace block),
		// both of which committed clean with zero warnings while
		// `show configuration` displayed the authored regex back verbatim.
		name := child.Keys[1]
		regex := ASPathRegexFromTokens(child.Keys[2:])
		// The flag travels with the WINNING span only: the instance tail
		// when it is non-empty, else the last non-empty body entry. A
		// bracketed span the join ignores (a shadowed body, an overwritten
		// entry) must not refuse a config whose effective regex is clean.
		unquotedBracket := asPathKeysHaveUnquotedBracket(child, 2)
		if regex == "" {
			// No tail on the instance node: the regex sits on a CHILD
			// leaf instead, which is what a hierarchical brace body
			// (`as-path AP1 { ".* 65000 .*"; }`) produces. Join that
			// leaf's keys for the same reason — an unquoted body lands as
			// Keys=[".*" "65000" ".*"] one level down and the previous
			// `entry.Keys[0]` read widened it identically. Last child
			// wins, preserving the pre-#6686 behaviour for a body that
			// somehow carries several leaves.
			for _, entry := range child.Children {
				if v := ASPathRegexFromTokens(entry.Keys); v != "" {
					regex = v
					unquotedBracket = asPathKeysHaveUnquotedBracket(entry, 0)
				}
			}
		}
		po.ASPaths[name] = &ASPathDef{Name: name, Regex: regex, RegexUnquotedBracket: unquotedBracket}
	}

	// Parse policy-statements. A named policy-statement may be defined across
	// MULTIPLE separate hierarchical blocks (two `policy-statement NAME { ... }`
	// braces), repeated `policy-options` roots, or group-expanded fragments —
	// each is a distinct AST instance. Flat `set policy-options policy-statement
	// NAME ...` lines already COMPOSE under one node via SetPath, so hierarchical
	// must merge the same way or the two shapes diverge. Reuse the existing map
	// entry (po.PolicyStatements, which persists across every instance AND across
	// repeated policy-options roots) AND a per-policy term index so later blocks
	// MERGE into the earlier one: new terms append in first-authored ORDER
	// (routing policy is ordered security/route-control state — an earlier reject
	// term must not be lost or reordered), and a repeated fragment of the SAME
	// term composes onto the existing PolicyTerm (route-filters / from / then all
	// accumulate). Within ONE policy-options root the term index (psTermIndex,
	// below) carries the composition across instances; ACROSS separate top-level
	// policy-options roots (each a distinct compilePolicyOptions call with a fresh
	// psTermIndex) the composition is re-seeded from the persisted ps.Terms
	// (#5824). Mirrors the prefix-list / community merge loops above (#5824).
	//
	// The pre-#5824 code created a FRESH PolicyStatement per instance and did an
	// unconditional `po.PolicyStatements[ps.Name] = ps`, so a second same-name
	// block silently REPLACED the first — its terms / route-filters / actions /
	// default action vanished. FRR then received a valid but INCOMPLETE route-map
	// (a lost reject term over-exports/over-imports; a lost accept term withdraws
	// reachability) while commit and daemon apply both looked successful.
	psTermIndex := make(map[string]map[string]*PolicyTerm)
	for _, inst := range bracketedGroupInstances8794(node.FindChildren("policy-statement")) {
		ps := po.PolicyStatements[inst.name]
		if ps == nil {
			ps = &PolicyStatement{Name: inst.name}
			po.PolicyStatements[inst.name] = ps
		}
		termsByName := psTermIndex[inst.name]
		if termsByName == nil {
			termsByName = make(map[string]*PolicyTerm)
			psTermIndex[inst.name] = termsByName
			// #5824 cross-root: psTermIndex is LOCAL to this compilePolicyOptions
			// call, but compilePolicyOptions runs once PER top-level policy-options
			// AST root (NewParser appends top-level nodes without merging). So a
			// second top-level `policy-options {}` root reuses the persisted `ps`
			// (from po.PolicyStatements) but gets a FRESH, empty termsByName — a
			// same-name term in that root would append as a DUPLICATE (a malformed
			// double route-map sequence in FRR) instead of composing. Seed
			// named terms only: malformed one-key placeholders must not absorb
			// or overwrite an authored term with the same leading body token.
			for _, t := range ps.Terms {
				if t == nil || t.nameless {
					continue
				}
				termsByName[t.Name] = t
			}
		}

		for _, prop := range inst.node.Children {
			switch prop.Name() {
			case "term":
				type policyTermInstance struct {
					name            string
					node            *Node
					nameless        bool
					nestedContainer bool
				}
				var termInstances []policyTermInstance
				if len(prop.Keys) >= 2 {
					termInstances = append(termInstances, policyTermInstance{
						name: prop.Keys[1], node: prop,
					})
				} else {
					// A one-key `term` container has no term-name token.
					// Its malformed body remains unparsed; only a single-key,
					// non-leaf child other than `from` or `then` can identify
					// an explicitly named nested term.
					_, name, nameless := policyNamelessTermBody12521(prop)
					if !nameless {
						for _, child := range prop.Children {
							if namedPolicyTermChild12521(child) {
								termInstances = append(termInstances, policyTermInstance{
									name: child.Name(), node: child, nestedContainer: true,
								})
							}
						}
					}
					if nameless {
						termInstances = append(termInstances, policyTermInstance{
							name: name, node: prop, nameless: true,
						})
					}
				}
				for _, termInst := range termInstances {
					termName := termInst.name
					termNode := termInst.node
					if termInst.nameless {
						// Do not use the authored-looking first body key as an
						// identity: it can collide with a real named term.
						term := &PolicyTerm{Name: termName, nameless: true}
						ps.Terms = append(ps.Terms, term)
						continue
					}
					if termNode == nil {
						continue
					}

					// Find or create term (flat set syntax may create multiple
					// nodes for the same term name)
					term, exists := termsByName[termName]
					if !exists {
						term = &PolicyTerm{Name: termName}
						termsByName[termName] = term
						ps.Terms = append(ps.Terms, term)
					}
					if termInst.nestedContainer {
						term.nestedContainer12521 = true
					}

					if len(termNode.Children) > 0 {
						parsePolicyTermChildren(term, termNode.Children)
					}
					tail := instanceValueTail(termNode, termName)
					if len(tail) > 0 {
						offset := len(termNode.Keys) - len(tail)
						var bracketed, quoted []bool
						if len(termNode.KeysBracketed) == len(termNode.Keys) {
							bracketed = termNode.KeysBracketed[offset:]
						}
						if len(termNode.KeysQuoted) == len(termNode.Keys) {
							quoted = termNode.KeysQuoted[offset:]
						}
						parsePolicyTermInlineKeys(term, tail, bracketed, quoted, termNode.BracketedClosed)
					}
				}
			case "from":
				ps.UnknownFrom = append(ps.UnknownFrom, policyStatementUnknownFrom11779(prop)...)
			case "to":
				// #16569: statement-level `to` has no typed matcher either;
				// record it on UnknownTo so the #11779-style gate rejects it
				// strict and forces every term to reject on tolerant loads.
				ps.UnknownTo = append(ps.UnknownTo, policyStatementUnknownFrom11779(prop)...)
			case "then":
				// #19331: statement-level (termless or trailing default) `then`
				// uses the exact same schema, flat-run expansion, and inline
				// action readers as term-level `then` so modifiers (`next-hop`,
				// `local-preference`, `metric`, `metric-type`, `community`,
				// `as-path-prepend`, `origin`, `load-balance`, `next`) are
				// compiled, validated, and rendered with zero drift from terms.
				// #12674/#16569 statement-level `from`/`to` tails are still
				// captured onto ps.UnknownFrom / ps.UnknownTo.
				dt := ensurePolicyStatementDefaultThen19331(ps)
				prevActions := len(dt.TerminalActions)
				parsePolicyThenNode19331(dt, prop, policyStatementThenSchema8939(), ps)
				syncPolicyStatementDefaultThen19331(ps, dt, prevActions)
			}
		}
		if tail := instanceValueTail(inst.node, inst.name); len(tail) > 0 {
			offset := len(inst.node.Keys) - len(tail)
			var bracketed, quoted []bool
			if len(inst.node.KeysBracketed) == len(inst.node.Keys) {
				bracketed = inst.node.KeysBracketed[offset:]
			}
			if len(inst.node.KeysQuoted) == len(inst.node.Keys) {
				quoted = inst.node.KeysQuoted[offset:]
			}
			parsePolicyStatementInlineTail19331(ps, tail, bracketed, quoted, inst.node.BracketedClosed)
		}
		// #5824: NO unconditional overwrite here — ps is the SHARED map entry, so
		// this instance's contributions are already merged into any earlier
		// same-name block's terms/actions in authored order.
	}

	return nil
}

// resolvePolicyCommunityOperands resolves defined community names used by
// `then community add|set` and the legacy bare replacement form. It runs
// after all policy-options roots compile, so forward definitions resolve too.
// Failed operands remain authored and set a compiler-only flag so strict
// validation and tolerant rendering preserve this first lookup result.
func resolvePolicyCommunityOperands(cfg *Config) {
	if cfg == nil {
		return
	}
	po := &cfg.PolicyOptions
	for _, ps := range po.PolicyStatements {
		if ps == nil {
			continue
		}
		for _, term := range ps.Terms {
			resolvePolicyTermCommunityOperands(po, term)
		}
		resolvePolicyTermCommunityOperands(po, ps.DefaultThen)
	}
}

func resolvePolicyTermCommunityOperands(po *PolicyOptionsConfig, term *PolicyTerm) {
	if term == nil {
		return
	}
	// #15665: resolve each value-carrying action independently.
	// Community (set/bare) and CommunityAdd (add) can coexist with
	// each other and with CommunityDelete. Each action keeps its
	// own failure flag: CommunityResolutionFailed for set/bare,
	// CommunityAddResolutionFailed for add.
	term.CommunityResolutionFailed = false
	term.CommunityAddResolutionFailed = false
	if term.CommunityAdd != "" {
		if value, ok := ResolveCommunityValueTokens(po, term.CommunityAdd); ok {
			term.CommunityAdd = value
		} else {
			term.CommunityAddResolutionFailed = true
		}
	}
	if term.Community != "" {
		if value, ok := ResolveCommunityValueTokens(po, term.Community); ok {
			term.Community = value
		} else {
			term.CommunityResolutionFailed = true
		}
	}
}

func ensurePolicyStatementDefaultThen19331(ps *PolicyStatement) *PolicyTerm {
	if ps.DefaultThen != nil {
		return ps.DefaultThen
	}
	dt := &PolicyTerm{Action: ps.DefaultAction}
	if len(ps.DefaultActionsSeen) > 0 {
		dt.TerminalActions = append([]string(nil), ps.DefaultActionsSeen...)
	}
	return dt
}

func policyDefaultThenHasContent19331(t *PolicyTerm) bool {
	if t == nil {
		return false
	}
	return t.NextHop != "" ||
		t.LoadBalance != "" ||
		t.HasLocalPreference ||
		t.HasMetric ||
		t.MetricType != 0 ||
		t.Community != "" ||
		t.CommunityOp != "" ||
		t.CommunityAdd != "" ||
		len(t.CommunityDelete) > 0 ||
		len(t.ASPathPrepend) > 0 ||
		t.Origin != "" ||
		t.NextPolicy ||
		t.NextTerm ||
		len(t.UnknownThen) > 0 ||
		t.hasNextHopOperand12070 ||
		t.hasASPathPrependOperand12070 ||
		t.invalidNextHopExtra12070 ||
		t.invalidASPathPrependExtra12070 ||
		t.invalidThenOperand12513 != "" ||
		t.invalidPolicyThenTail12517 ||
		t.quotedThenNextHopReject12517 ||
		t.invalidNextPolicy11780
}

func syncPolicyStatementDefaultThen19331(ps *PolicyStatement, dt *PolicyTerm, prevActions int) {
	if ps == nil || dt == nil {
		return
	}
	for _, a := range dt.TerminalActions[prevActions:] {
		recordPolicyDefaultAction14433(ps, a)
	}
	if dt.quotedThenNextHopReject12517 {
		ps.DefaultAction = "reject"
	}
	dt.Action = ps.DefaultAction
	if policyDefaultThenHasContent19331(dt) {
		ps.DefaultThen = dt
	} else {
		ps.DefaultThen = nil
	}
}

func parsePolicyStatementInlineTail19331(ps *PolicyStatement, keys []string, bracketed, quoted []bool, bracketedClosed bool) {
	if ps == nil || len(keys) == 0 {
		return
	}
	dt := ensurePolicyStatementDefaultThen19331(ps)
	prevActions := len(dt.TerminalActions)
	parsePolicyTermInlineKeysWithStmt(dt, ps, keys, bracketed, quoted, bracketedClosed)
	syncPolicyStatementDefaultThen19331(ps, dt, prevActions)
}

func recordPolicyStatementTrailingClause19331(stmt *PolicyStatement, node *Node, start int) {
	if stmt == nil || node == nil {
		return
	}
	recordFromKeys := func(keys []string, fromIdx int) {
		for i := fromIdx; i < len(keys); i++ {
			switch keys[i] {
			case "from":
				if i+1 >= len(keys) || keys[i+1] == "then" || keys[i+1] == "from" || keys[i+1] == "to" {
					stmt.UnknownFrom = append(stmt.UnknownFrom, policyFromMissingPredicate11779)
				} else {
					stmt.UnknownFrom = append(stmt.UnknownFrom, keys[i+1])
				}
			case "to":
				if i+1 >= len(keys) || keys[i+1] == "then" || keys[i+1] == "from" || keys[i+1] == "to" {
					stmt.UnknownTo = append(stmt.UnknownTo, policyFromMissingPredicate11779)
				} else {
					stmt.UnknownTo = append(stmt.UnknownTo, keys[i+1])
				}
			}
		}
	}
	var scanChild func(*Node)
	scanChild = func(child *Node) {
		if child == nil {
			return
		}
		switch child.Name() {
		case "from":
			stmt.UnknownFrom = append(stmt.UnknownFrom, policyStatementUnknownFrom11779(child)...)
		case "to":
			stmt.UnknownTo = append(stmt.UnknownTo, policyStatementUnknownFrom11779(child)...)
		default:
			recordFromKeys(child.Keys, 0)
			for _, gc := range child.Children {
				scanChild(gc)
			}
		}
	}
	if start < len(node.Keys) {
		recordFromKeys(node.Keys, start)
	}
	for _, child := range node.Children {
		scanChild(child)
	}
}

// recordPolicyStatementCommunityTail19331 scans a statement-level `then
// community` node beyond its operation + operand(s) for trailing `from`/`to`
// clauses, without mistaking a community literally named `from` or `to` for a
// match clause.
func recordPolicyStatementCommunityTail19331(stmt *PolicyStatement, node *Node) {
	if stmt == nil || node == nil || len(node.Keys) == 0 {
		return
	}
	var vals []string
	var bracketed []bool
	var collect func(*Node, int)
	collect = func(cur *Node, start int) {
		if cur == nil {
			return
		}
		for i := start; i < len(cur.Keys); i++ {
			if start == 1 && cur.Keys[i] == cur.Keys[0] && !cur.KeyQuoted(i) {
				continue
			}
			if cur.Keys[i] == "" {
				continue
			}
			vals = append(vals, cur.Keys[i])
			bracketed = append(bracketed, cur.KeyBracketed(i))
		}
		for _, child := range cur.Children {
			collect(child, 0)
		}
	}
	collect(node, 1)
	if len(vals) == 0 {
		return
	}
	start := 0
	end := 0
	switch vals[0] {
	case "none":
		end = 1
	case "add", "delete", "set":
		start = 1
		if start >= len(vals) {
			return
		}
		end = start + 1
		if bracketed[start] {
			for end < len(vals) && bracketed[end] {
				end++
			}
		}
	default:
		end = 1
		if bracketed[0] {
			for end < len(vals) && bracketed[end] {
				end++
			}
		}
	}
	for i := end; i < len(vals); i++ {
		switch vals[i] {
		case "from":
			if i+1 >= len(vals) || vals[i+1] == "then" || vals[i+1] == "from" || vals[i+1] == "to" {
				stmt.UnknownFrom = append(stmt.UnknownFrom, policyFromMissingPredicate11779)
			} else {
				stmt.UnknownFrom = append(stmt.UnknownFrom, vals[i+1])
			}
		case "to":
			if i+1 >= len(vals) || vals[i+1] == "then" || vals[i+1] == "from" || vals[i+1] == "to" {
				stmt.UnknownTo = append(stmt.UnknownTo, policyFromMissingPredicate11779)
			} else {
				stmt.UnknownTo = append(stmt.UnknownTo, vals[i+1])
			}
		}
	}
}
func policyStatementUnknownFrom11779(node *Node) []string {
	if node == nil {
		return nil
	}
	if len(node.Keys) > 1 {
		return []string{node.Keys[1]}
	}
	opaque := policyFromOpaqueChildNames11779(node)
	if len(opaque) == 0 {
		return []string{policyFromMissingPredicate11779}
	}
	return opaque
}

// recordPolicyDefaultAction14433 stores an authored statement-level default
// and preserves the distinct authored set for the #14433 conflict gate.
// Repeated same-action defaults stay recorded once (redundancy, not conflict).
func recordPolicyDefaultAction14433(stmt *PolicyStatement, action string) {
	if stmt == nil {
		return
	}
	stmt.DefaultAction = action
	for _, seen := range stmt.DefaultActionsSeen {
		if seen == action {
			return
		}
	}
	stmt.DefaultActionsSeen = append(stmt.DefaultActionsSeen, action)
}

const policyFromMissingPredicate11779 = "<missing match predicate>"

// policyFromListValues flattens a single `from <leaf> ...` node — where leaf
// is one of protocol, prefix-list, community or as-path — into the values it
// carries, quarantining an opaque body under the #11779
// strict-reject / tolerant-fail-closed gate. It is the ONE place that decides
// "opaque body" for all four leaves (#17202): the four arms used to duplicate
// that decision with two different predicates, and the broader one
// (!IsLeaf && Children) turned the value-block spelling `leaf { a; b; }`
// into a strict rejection for three leaves while protocol kept working.
//
// An opaque body is present in exactly two shapes:
//   - valued leaf with a body: `prefix-list PL1 { neighbor 10.0.0.1; }` —
//     values on the node's Keys AND a non-empty Children list; or
//   - nested value with a body: `prefix-list { PL1 { neighbor …; } }` — a
//     value child that itself carries children.
//
// Only LEAF children of an unvalued leaf (`leaf { a; b; }`, #6689) are
// values. When an opaque body fires, the values on the node's own keys are
// kept as typed matches and the child NAMES are quarantined in UnknownFrom;
// no grandchild token is promoted. With no opaque body every token is a
// plain value, read by plainListValues (ast.go), the single plain-list
// reader for all five admitted spellings. Junos has no per-value option
// keyword on any of these four leaves, so the descent carries no promotion
// hazard (unlike `system ntp server`, #6690); blank tokens are skipped
// because every returned value is installed as a typed match.
//
// The returned quarantine list is non-empty exactly when an opaque body
// fires, so the caller appends it unconditionally.
func policyFromListValues(fc *Node) (values []string, opaque []string) {
	if fc == nil {
		return nil, nil
	}
	if len(fc.Keys) > 1 && len(fc.Children) > 0 {
		return policyFromKeepKeysAndQuarantine(fc)
	}
	for _, child := range fc.Children {
		if child != nil && len(child.Children) > 0 {
			return policyFromKeepKeysAndQuarantine(fc)
		}
	}
	return plainListValues(fc), nil
}

// policyFromKeepKeysAndQuarantine implements the opaque arm of
// policyFromListValues: keep the values authored on the node's own keys,
// quarantine every child name, and promote no child token.
func policyFromKeepKeysAndQuarantine(fc *Node) (values []string, opaque []string) {
	for _, tok := range fc.Keys[1:] {
		if tok != "" {
			values = append(values, tok)
		}
	}
	return values, policyFromOpaqueChildNames11779(fc)
}

// parseRouteFilterLen parses a Junos route-filter length token of the
// form "/24" (the leading slash is how Junos writes "upto /24") or a
// bare "24". It returns (n, true) only for a well-formed length in the
// valid range 1..128; a malformed or out-of-range token yields
// (0, false) so the caller leaves UptoLen at 0 and the renderer
// degrades safely (#2072). Upper bound is 128 (IPv6 max); the renderer
// separately clamps against the per-family max and the prefix length.
//
// Zero is REJECTED on purpose (Codex #2102 MAJOR): "upto /0" is not a
// meaningful length, and UptoLen is a plain int with no presence bit, so
// accepting 0 would make an explicit "upto /0" indistinguishable from an
// unset UptoLen. Keeping 0 strictly as "unset" lets the renderer treat
// UptoLen==0 unambiguously as the degrade case.
func parseRouteFilterLen(tok string) (int, bool) {
	tok = strings.TrimPrefix(tok, "/")
	// Require digits only — strconv.Atoi would also accept signed forms
	// like "+24" or "-0", which are not valid Junos length tokens (Codex
	// #2102 MINOR). An empty token (e.g. a bare "/") has no digits and is
	// rejected here.
	if tok == "" {
		return 0, false
	}
	for _, c := range tok {
		if c < '0' || c > '9' {
			return 0, false
		}
	}
	n, err := strconv.Atoi(tok)
	if err != nil || n < 1 || n > 128 {
		return 0, false
	}
	return n, true
}

// parseRouteFilterRange parses a Junos "prefix-length-range" length token of
// the form "/16-/24" (or the slashless "16-24") into its low and high
// prefix-length bounds. It returns (low, high, true) only when BOTH bounds are
// well-formed lengths in 1..128; any malformed token (missing dash, empty
// half, non-numeric, out of range) yields (0, 0, false) so the caller leaves
// RangeLow/RangeHigh at 0 and the strict gate / renderer treat 0 as "no
// parseable range" (#2525). Ordering (low<=high), the per-family max, and the
// base-prefix floor are enforced separately by validateRouteFilterMatchTypesStrict
// — this helper only parses syntax.
func parseRouteFilterRange(tok string) (low, high int, ok bool) {
	parts := strings.SplitN(tok, "-", 2)
	if len(parts) != 2 {
		return 0, 0, false
	}
	lo, okLo := parseRouteFilterLen(parts[0])
	hi, okHi := parseRouteFilterLen(parts[1])
	if !okLo || !okHi {
		return 0, 0, false
	}
	return lo, hi, true
}

// routeFilterTrailingToken extracts the single trailing argument token of a
// hierarchical-parse route-filter node (the "/N" for upto, the "/lo-/hi" for
// prefix-length-range, the CIDR for through). It reaches the compiler in two
// shapes: brace parse puts it at Keys[3]; flat-set SetPath nests it as the
// first key of the first child. Returns "" when neither shape carries it.
func routeFilterTrailingToken(fc *Node) string {
	if len(fc.Keys) >= 4 {
		return fc.Keys[3]
	}
	if len(fc.Children) > 0 && len(fc.Children[0].Keys) > 0 {
		return fc.Children[0].Keys[0]
	}
	return ""
}

func markMalformedPolicyFromList11779(term *PolicyTerm, leaf, reason string) {
	if term == nil || term.invalidFromSyntax11779 != "" {
		return
	}
	term.invalidFromSyntax11779 = fmt.Sprintf(
		"malformed bracketed `from %s` list: %s", leaf, reason,
	)
}

// policyTermFromChildren11779 reads typed children from a policy `from` node.
// Compact `from leaf ...` keys and child-body statements are both semantic.
func policyTermFromChildren11779(term *PolicyTerm, fromNode *Node, fromSchema *schemaNode) []*Node {
	if fromNode == nil {
		return nil
	}

	splitChildren := func(children []*Node) []*Node {
		var split []*Node
		for i, child := range children {
			parts := splitPolicyTermFromRun11779(term, child, fromSchema, true)
			if len(parts) == 1 && parts[0] == child {
				if split != nil {
					split = append(split, child)
				}
				continue
			}
			if split == nil {
				split = make([]*Node, 0, len(children))
				split = append(split, children[:i]...)
			}
			split = append(split, parts...)
		}
		if split == nil {
			return children
		}
		return split
	}

	children := splitChildren(fromNode.Children)
	if len(fromNode.Keys) <= 1 {
		return children
	}
	tail := *fromNode
	tail.replaceKeys(
		fromNode.Keys[1:],
		maskSlice(keyMask(fromNode.KeysQuoted, len(fromNode.Keys)), 1, len(fromNode.Keys)),
		maskSlice(keyMask(fromNode.KeysBracketed, len(fromNode.Keys)), 1, len(fromNode.Keys)),
		fromNode.BracketedClosed,
	)
	tail.Children = nil
	parts := splitPolicyTermFromRun11779(term, &tail, fromSchema, true)
	return append(parts, children...)
}

// splitPolicyTermFromRun11779 separates schema-known match siblings in a
// packed `from` key run. Opaque tails are retained as synthetic leaves for the
// ordinary UnknownFrom gate.
func splitPolicyTermFromRun11779(
	term *PolicyTerm, run *Node, fromSchema *schemaNode, preserveUnknown bool,
) []*Node {
	if run == nil || len(run.Keys) == 0 || len(run.Children) > 0 || fromSchema == nil {
		return []*Node{run}
	}
	keys := run.Keys
	quoted := keyMask(run.KeysQuoted, len(keys))
	bracketed := keyMask(run.KeysBracketed, len(keys))
	var nodes []*Node
	appendSpan := func(start, end int) {
		if start == 0 && end == len(keys) {
			nodes = append(nodes, run)
			return
		}
		part := *run
		part.replaceKeys(
			keys[start:end],
			maskSlice(quoted, start, end),
			maskSlice(bracketed, start, end),
			run.BracketedClosed,
		)
		part.Children = nil
		part.IsLeaf = true
		nodes = append(nodes, &part)
	}

	routeFilterSchema := resolveSchemaChild(fromSchema, "route-filter")
	for i := 0; i < len(keys); {
		if run.KeyQuoted(i) {
			if preserveUnknown {
				appendSpan(i, len(keys))
			}
			break
		}
		childSchema := resolveSchemaChild(fromSchema, keys[i])
		if childSchema == nil {
			if preserveUnknown {
				appendSpan(i, len(keys))
			}
			break
		}
		n, _ := consumeNodeKeys(keys[i:], childSchema)
		if childSchema == routeFilterSchema {
			n = packedRouteFilterWidth(keys, i, n)
		}
		if n <= 0 {
			break
		}
		if childSchema.multi && childSchema.children == nil && n > 1 {
			for j := i + n - 1; j < i+n; j++ {
				if run.KeyBracketed(j) && !run.BracketedClosed {
					markMalformedPolicyFromList11779(term, keys[i], "list did not close")
					break
				}
			}
			for n < len(keys)-i {
				next := i + n
				if run.KeyBracketed(next) {
					if !run.BracketedClosed && policyTermClauseKeyword11779(keys[next]) {
						break
					}
					n++
					continue
				}
				if run.KeyQuoted(next) {
					n++
					continue
				}
				if resolveSchemaChild(fromSchema, keys[next]) != nil ||
					policyTermInlineKeywords[keys[next]] {
					break
				}
				n++
			}
		}
		if i == 0 && n == len(keys) {
			return []*Node{run}
		}
		appendSpan(i, i+n)
		i += n
	}
	return nodes
}

// parsePolicyTermChildren handles hierarchical form of policy term
// where "from" and "then" are child nodes.
func parsePolicyTermChildren(term *PolicyTerm, children []*Node) {
	for _, tc := range children {
		switch tc.Name() {
		case "from":
			fromSchema := refPolicyTermFrom.resolve()
			fromChildren := policyTermFromChildren11779(term, tc, fromSchema)
			if len(fromChildren) == 0 {
				term.UnknownFrom = append(term.UnknownFrom, policyFromMissingPredicate11779)
			}
			for _, fc := range fromChildren {
				switch fc.Name() {
				case "protocol", "prefix-list", "community", "as-path":
					// All four are plain multi-value lists (match ANY across
					// repeated siblings, #2642): the bracket list collapses
					// onto one leaf's Keys (#2419/#2689/#2008 H18) and the
					// block spelling files one child per value (#6689).
					// policyFromListValues is the single reader + opaque
					// decision for all four (#17202); route only its result
					// to the field named by the leaf.
					values, opaque := policyFromListValues(fc)
					switch fc.Name() {
					case "protocol":
						term.FromProtocols = append(term.FromProtocols, values...)
					case "prefix-list":
						term.PrefixList = append(term.PrefixList, values...)
					case "community":
						term.FromCommunity = append(term.FromCommunity, values...)
					case "as-path":
						term.FromASPath = append(term.FromASPath, values...)
					}
					term.UnknownFrom = append(term.UnknownFrom, opaque...)
				case "route-filter":
					if len(fc.Keys) >= 3 {
						rf := &RouteFilter{
							Prefix:    fc.Keys[1],
							MatchType: fc.Keys[2],
							inherited: fc.InheritedFrom != "",
						}
						// "upto", "prefix-length-range", and "through" all carry
						// a trailing argument token (a "/N" length, a "/lo-/hi"
						// range, or a CIDR prefix). It reaches the compiler in
						// two shapes (#2072/#2525):
						//   - brace parse: a single leaf, the arg at Keys[3];
						//   - flat-set SetPath: a container node with the arg as
						//     its first child key (Children[0].Keys[0]). On a
						//     single-line flat set the child also folds trailing
						//     clause tokens, so read only its first key.
						switch rf.MatchType {
						case "upto":
							if argTok := routeFilterTrailingToken(fc); argTok != "" &&
								!policyTermInlineKeywords[argTok] {
								rf.UptoToken = argTok
								if n, ok := parseRouteFilterLen(argTok); ok {
									rf.UptoLen = n
								}
							}
						case "prefix-length-range":
							if argTok := routeFilterTrailingToken(fc); argTok != "" {
								if lo, hi, ok := parseRouteFilterRange(argTok); ok {
									rf.RangeLow = lo
									rf.RangeHigh = hi
								}
							}
						case "through":
							rf.ThroughPrefix = routeFilterTrailingToken(fc)
						}
						term.RouteFilters = append(term.RouteFilters, rf)
					}
				case "then", "to":
					term.UnknownFrom = append(term.UnknownFrom, fc.Name())
				default:
					term.UnknownFrom = append(term.UnknownFrom, fc.Name())
				}
			}
		case "to":
			// #16569: `to` is the sibling match clause of `from` (Junos:
			// `to neighbor X` in a BGP import policy ≡ `from neighbor X`,
			// `to protocol`/`to level` likewise scope the term). xpf has no
			// typed `to` matcher, so record the first predicate leaf on
			// UnknownTo — mirroring policyStatementUnknownFrom11779 — and
			// let the gate strict-reject / tolerant-force-reject.
			term.UnknownTo = append(term.UnknownTo, policyStatementUnknownFrom11779(tc)...)
		case "then":
			parsePolicyThenNode19331(term, tc, policyTermThenSchema8939(), nil)
		}
	}
	if term.quotedThenNextHopReject12517 {
		term.Action = "reject"
	}
}

// parsePolicyThenNode19331 is the single SSOT reader for both term-level `then`
// (stmt == nil) and statement-level `then` (stmt != nil). Both expand flat runs
// against their shared policyThenChildren grammar, parse every modelled action
// identically, capture #16569 unmodelled Junos actions on UnknownThen, retain
// #12517 extra tails, and delegate inline packed keys on tc.Keys to
// parsePolicyTermInlineKeysWithStmt. When stmt != nil, any statement-level
// `from`/`to` clause or trailing `from`/`to` tail is recorded on
// stmt.UnknownFrom / stmt.UnknownTo (#11779/#12674/#16569).
func parsePolicyThenNode19331(term *PolicyTerm, tc *Node, thenSchema *schemaNode, stmt *PolicyStatement) {
	if term == nil || tc == nil {
		return
	}
	// #8939: `set … then accept load-balance per-packet local-preference 200`
	// nests each action under the previous one, so expandFlatRun flattens them
	// into sibling nodes before reading.
	for _, ac := range expandFlatRun(tc.Children, thenSchema) {
		action := ac.Name()
		extraCount := -1
		switch action {
		case "from":
			if stmt != nil {
				stmt.UnknownFrom = append(stmt.UnknownFrom, policyStatementUnknownFrom11779(ac)...)
			}
		case "to":
			if stmt != nil {
				stmt.UnknownTo = append(stmt.UnknownTo, policyStatementUnknownFrom11779(ac)...)
			}
		case "accept":
			term.Action = "accept"
			term.TerminalActions = append(term.TerminalActions, "accept")
			extraCount = 0
		case "reject":
			term.Action = "reject"
			term.TerminalActions = append(term.TerminalActions, "reject")
			extraCount = 0
		case "next":
			recordPolicyNextAction11780(term, nodeVal(ac))
			extraCount = 1
		case "next-hop":
			term.hasNextHopOperand12070 = true
			term.NextHop = nodeVal(ac)
			if stmt != nil && (len(ac.Keys) > 2 || len(ac.Children) > 0) {
				recordPolicyStatementTrailingClause19331(stmt, ac, 2)
			}
		case "load-balance":
			v := nodeVal(ac)
			if v == "" {
				recordInvalidPolicyThenOperand12513(term, "load-balance", "")
			} else {
				term.LoadBalance = v
			}
			extraCount = 1
		case "local-preference":
			v := nodeVal(ac)
			if n, err := strconv.Atoi(v); err == nil && v != "" {
				term.LocalPreference = n
				term.HasLocalPreference = true
			} else {
				recordInvalidPolicyThenOperand12513(term, "local-preference", v)
			}
			extraCount = 1
		case "metric":
			v := nodeVal(ac)
			if n, err := strconv.Atoi(v); err == nil && v != "" {
				term.Metric = n
				term.HasMetric = true
			} else {
				recordInvalidPolicyThenOperand12513(term, "metric", v)
			}
			extraCount = 1
		case "metric-type":
			v := nodeVal(ac)
			if n, err := strconv.Atoi(v); err == nil && v != "" && n != 0 {
				term.MetricType = n
			} else {
				recordInvalidPolicyThenOperand12513(term, "metric-type", v)
			}
			extraCount = 1
		case "community":
			// `then community` is a multi-value leaf that packs an
			// optional operation keyword (add|delete|set|none) plus the
			// community value onto Keys / Children. Read every token via
			// the SSOT and interpret the operation (#2848).
			applyCommunityAction(term, firewallMatchValues(ac))
			if extra := policyThenCommunityTail12517(ac); extra != "" {
				recordPolicyThenTail12517(term, action, extra)
			}
			if stmt != nil {
				recordPolicyStatementCommunityTail19331(stmt, ac)
			}
		case "as-path-prepend":
			// `then as-path-prepend` is multi-value. Read every entry
			// through the firewallMatchValues SSOT, then split quoted
			// multi-ASN values before storing the operands (#2892/#12070).
			term.hasASPathPrependOperand12070 = true
			term.ASPathPrepend = appendPolicyASPathPrependOperands(term.ASPathPrepend, firewallMatchValues(ac))
			if stmt != nil {
				recordPolicyStatementTrailingClause19331(stmt, ac, 1)
			}
		case "origin":
			v := nodeVal(ac)
			if v == "" {
				recordInvalidPolicyThenOperand12513(term, "origin", "")
			} else {
				term.Origin = v
			}
			extraCount = 1
		default:
			// #16569: a *known Junos* `then` action keyword xpf
			// does not model (e.g. `preference`, `tag`) was
			// silently skipped here with only the #10707
			// advisory, while the packed term-line spelling
			// already strict-rejects unknown actions via #12517.
			// Arbitrary unknown words stay the #10707 open-world
			// case (#12517 B2) and are NOT recorded; only the
			// known-but-unmodelled Junos actions are.
			if action != "" && policyTermKnownUnmodelledThen16569[action] {
				term.UnknownThen = append(term.UnknownThen, action)
			}
		}
		// An unknown statement keyword here is a separate authored
		// statement under an open-world container: the #10707
		// prewalk names it, `show configuration` keeps it, and strict
		// commit stays compatible. Only tails of the recognized
		// actions above are #12517 evidence.
		if extraCount >= 0 {
			if extra := policyThenNodeExtra12517(ac, extraCount); extra != "" {
				recordPolicyThenTail12517(term, action, extra)
				if stmt != nil {
					recordPolicyStatementTrailingClause19331(stmt, ac, 1+extraCount)
				}
			}
		}
	}
	if len(tc.Keys) >= 2 {
		parsePolicyTermInlineKeysWithStmt(term, stmt, tc.Keys, tc.KeysBracketed, tc.KeysQuoted, tc.BracketedClosed)
	}
	if term.quotedThenNextHopReject12517 {
		term.Action = "reject"
	}
}
func policyFromOpaqueChildNames11779(node *Node) []string {
	if node == nil {
		return nil
	}
	var names []string
	for _, child := range node.Children {
		if child != nil && child.Name() != "" {
			names = append(names, child.Name())
		}
	}
	return names
}

func recordPolicyNextAction11780(term *PolicyTerm, value string) {
	switch value {
	case "policy":
		term.NextPolicy = true
		return
	case "term":
		// #16872: `then next term` is a documented Junos flow-control
		// action (skip to the next term of the same policy; modifiers
		// already recorded still apply). It is the explicit spelling of
		// the fall-through a modifier-only term already gets, so no
		// Action is recorded — only the marker for display/conflict
		// judgement.
		term.NextTerm = true
		return
	}
	term.invalidNextPolicy11780 = true
	term.invalidNextPolicyValue11780 = value
	term.Action = "reject"
}

// applyCommunityAction interprets the tokens of a `then community` clause and
// records the requested operation on the term (#2848). Junos/vSRX supports four
// community operations in a policy term:
//
//   - `then community set <value>`  → replace the whole community attribute
//   - `then community <value>`      → replace (legacy bare form, back-compat)
//   - `then community add <value>`  → append (FRR `set community <v> additive`)
//   - `then community delete <name>`→ strip members matching the named
//     community-list (FRR `set comm-list <name> delete`)
//   - `then community none`         → strip all communities (FRR `set community none`)
//
// vals is the flattened token list of the clause (operation keyword first when
// present, then the value/name). The first token selects the operation; any
// other first token is treated as a bare replace value.
//
// #15665: `delete` is decoupled from the value-carrying operations. It only
// appends to CommunityDelete and never overwrites CommunityOp/Community/
// CommunityAdd, so `community delete C1; community add C2;` (either order)
// keeps both actions. Repeated `add` statements accumulate their values in
// authored order instead of overwriting. `none` strips everything and
// therefore still clears every other community action.
func applyCommunityAction(term *PolicyTerm, vals []string) {
	if len(vals) == 0 {
		recordInvalidPolicyThenOperand12513(term, "community", "")
		return
	}
	switch vals[0] {
	case "none":
		term.CommunityOp = "none"
		term.Community = ""
		term.CommunityAdd = ""
		term.CommunityDelete = nil
	case "add":
		joined := strings.TrimSpace(strings.Join(vals[1:], " "))
		if len(vals) < 2 || joined == "" {
			recordInvalidPolicyThenOperand12513(term, "community", "")
			return
		}
		if term.CommunityAdd == "" {
			term.CommunityAdd = joined
		} else {
			term.CommunityAdd += " " + joined
		}
		if term.CommunityOp == "none" || term.CommunityOp == "delete" {
			term.CommunityOp = "add"
		} else if term.CommunityOp != "set" && term.Community == "" {
			// No set/bare replace coexists: the add is the term's
			// value-carrying operation. When a replace does coexist
			// (CommunityOp ""/"set" with Community set), keep
			// CommunityOp on the replace and render the add after it.
			term.CommunityOp = "add"
		}
	case "delete":
		// `then community delete [ listA listB ]` flattens (the lexer strips
		// the brackets) to vals = ["delete","listA","listB"], so every
		// referenced community-list name is in vals[1:]. FRR's
		// `set comm-list <name> delete` clause strips ONE list per line, so
		// accumulate all names (reading only vals[1] would silently drop
		// listB... — the #2419/#2902 multi-value trap) and append so repeated
		// `set ... then community delete` lines also keep every name.
		// #15665: do NOT touch CommunityOp/Community/CommunityAdd here.
		var names []string
		for _, v := range vals[1:] {
			if strings.TrimSpace(v) != "" {
				names = append(names, v)
			}
		}
		if len(names) == 0 {
			recordInvalidPolicyThenOperand12513(term, "community", "")
			return
		}
		term.CommunityDelete = append(term.CommunityDelete, names...)
		if term.CommunityOp == "" && term.Community == "" && term.CommunityAdd == "" {
			// Pure-delete term: keep the legacy scalar marker so
			// persisted/legacy consumers still recognise it. The
			// renderer no longer depends on it (it emits delete
			// whenever CommunityDelete is non-empty).
			term.CommunityOp = "delete"
		}
	case "set":
		joined := strings.TrimSpace(strings.Join(vals[1:], " "))
		if len(vals) < 2 || joined == "" {
			recordInvalidPolicyThenOperand12513(term, "community", "")
			return
		}
		term.CommunityOp = "set"
		term.Community = joined
	default:
		// Bare `then community <value>` — legacy replace form.
		joined := strings.TrimSpace(strings.Join(vals, " "))
		if joined == "" {
			recordInvalidPolicyThenOperand12513(term, "community", "")
			return
		}
		term.CommunityOp = ""
		term.Community = joined
	}
}

// policyTermInlineKeywords is the set of clause keywords recognized by
// parsePolicyTermInlineKeys. It is used to find where a variable-length
// value run (e.g. a multi-protocol "from protocol [ ... ]" list) ends.
var policyTermInlineKeywords = map[string]bool{
	"from": true, "then": true, "to": true, "protocol": true, "prefix-list": true,
	"route-filter": true, "next-hop": true, "load-balance": true,
	"local-preference": true, "metric": true, "metric-type": true,
	"community": true, "as-path": true, "as-path-prepend": true,
	"origin": true, "accept": true, "reject": true, "next": true,
	"neighbor": true, "rib": true, "instance": true, "interface": true,
	"family": true, "tag": true, "area": true,
}

// policyTermThenInlineKeywords identifies action/clause boundaries while
// reading next-hop tails and AS-path-prepend value runs. The broader
// policyTermInlineKeywords set also contains `from`-side keywords like `tag`
// and `area`; treating those as boundaries would erase invalid operands before
// validatePolicyThenOperandsStrict could reject them.
var policyTermThenInlineKeywords = map[string]bool{
	"from": true, "then": true, "next-hop": true, "load-balance": true,
	"local-preference": true, "metric": true, "metric-type": true,
	"community": true, "as-path-prepend": true, "origin": true,
	"accept": true, "reject": true, "next": true,
}

// From-match words are parsed by the main inline switch even when encountered
// after a then action. An AS-path-prepend run must stop before them without
// consuming them so tolerant boot/sync retains the match and strict validation
// can reject the invalid prepend tail (#12070 R7-F1).
var policyTermFromMatchInlineKeywords12070 = map[string]bool{
	"protocol": true, "prefix-list": true, "route-filter": true, "as-path": true,
}

// policyTermDroppedFromWords12517 are the remaining Junos from-match words the
// inline main switch has no case for: after a then action it silently drops
// them (#12517 RES-7). They are deliberately NOT added to the #12070 map above,
// which #12513 also uses to decide that a term-line operand slot holds a
// keyword: a community defined with one of these names stays a valid
// `then community` value, and an AS-path-prepend run keeps absorbing them as
// invalid operands so tolerant rendering still omits the whole prepend.
var policyTermDroppedFromWords12517 = map[string]bool{
	"family": true, "neighbor": true, "interface": true, "instance": true, "rib": true,
}

// isPolicyThenFromWord12517 reports a from-match word that the inline reader
// reinterprets as a match (#12070 map) or drops (#12517 map) when it appears
// in a then-action position.
func isPolicyThenFromWord12517(tok string) bool {
	return policyTermFromMatchInlineKeywords12070[tok] || policyTermDroppedFromWords12517[tok]
}

func recordPolicyThenTail12517(term *PolicyTerm, action, value string) {
	if term == nil || term.invalidPolicyThenTail12517 {
		return
	}
	term.invalidPolicyThenTail12517 = true
	term.invalidPolicyThenTailAction12517 = action
	term.invalidPolicyThenTailValue12517 = value
}

func recordPolicyThenInlineTail12517(term *PolicyTerm, keys []string, i int, action string, active bool) {
	if active && i+1 < len(keys) && !policyTermThenInlineKeywords[keys[i+1]] {
		recordPolicyThenTail12517(term, action, keys[i+1])
	}
}

func isQuotedThenNextHopReject12517(keys []string, quoted, bracketed []bool, i int) bool {
	return i+2 < len(keys) && keys[i] == "then" &&
		keys[i+1] == "next-hop" && keys[i+2] == "reject" &&
		((i < len(quoted) && quoted[i]) || (i < len(bracketed) && bracketed[i]))
}

// policyThenNodeExtra12517 returns the first non-empty token a child-path
// `then` statement carries beyond its keyword and `expected` operands,
// counting its own Keys and then its nested children in order, or "".
func policyThenNodeExtra12517(node *Node, expected int) string {
	seen := 0
	var visit func(*Node, bool) string
	visit = func(current *Node, skipHead bool) string {
		if current == nil {
			return ""
		}
		start := 0
		if skipHead {
			start = 1
		}
		for i := start; i < len(current.Keys); i++ {
			if current.Keys[i] == "" {
				continue
			}
			if seen == expected {
				return current.Keys[i]
			}
			seen++
		}
		for _, child := range current.Children {
			if extra := visit(child, false); extra != "" {
				return extra
			}
		}
		return ""
	}
	return visit(node, true)
}

// policyThenCommunityTail12517 returns the first token a child-path
// `then community` statement carries beyond its operation and value, or "".
// It reads the same values as firewallMatchValues. `none` takes no value.
// The value of add, delete, set, or the bare replace form is one token or,
// when the operator authored a `[ ... ]` list at the value slot, the whole
// contiguous list; a token after the closing bracket is a tail.
//
// Bracket provenance is the only signal for the list's extent, and some
// trees carry none: display-set output (FormatSet) prints a leaf's list
// without brackets, and trees persisted before #6668 never recorded them.
// With no bracketed token at all, a multi-token value is ambiguous, so the
// whole run stays the value as on master: every token is applied, nothing
// is dropped, and the community reference gate still rejects a token that
// is neither a community literal nor a defined community.
func policyThenCommunityTail12517(node *Node) string {
	if node == nil || len(node.Keys) == 0 {
		return ""
	}
	var values []string
	var bracketed []bool
	provenance := false
	appendValue := func(owner *Node, i int) {
		if owner.Keys[i] == "" {
			return
		}
		values = append(values, owner.Keys[i])
		bracketed = append(bracketed, owner.KeyBracketed(i))
		provenance = provenance || owner.KeyBracketed(i)
	}
	for i := 1; i < len(node.Keys); i++ {
		if node.Keys[i] == node.Keys[0] && !node.KeyQuoted(i) {
			continue // firewallMatchValues drops bare self-repeats too
		}
		appendValue(node, i)
	}
	for _, child := range node.Children {
		for i := range child.Keys {
			appendValue(child, i)
		}
	}
	if len(values) == 0 {
		return ""
	}
	start := 0
	switch values[0] {
	case "none":
		if len(values) > 1 {
			return values[1]
		}
		return ""
	case "add", "delete", "set":
		start = 1
	}
	if start >= len(values) || !provenance {
		return ""
	}
	end := start + 1
	if bracketed[start] {
		for end < len(values) && bracketed[end] {
			end++
		}
	}
	if end < len(values) {
		return values[end]
	}
	return ""
}

var policyTermFromUnsupportedThenKeywords11779 = map[string]bool{
	"accept": true, "as-path-prepend": true, "load-balance": true,
	"local-preference": true, "metric": true, "metric-type": true,
	"next": true, "next-hop": true, "origin": true, "reject": true,
}

func skipUnknownPolicyTermFromTail11779(keys []string, i int) int {
	for i+1 < len(keys) && !policyTermInlineKeywords[keys[i+1]] {
		i++
	}
	return i
}
func policyTermClauseKeyword11779(key string) bool {
	return key == "from" || key == "then"
}

// policyTermMatchClauseKeyword16569 is the clause set for `to`-aware
// readers (#16569): `to` opens a sibling match clause like `from`/`then`.
// Quoted-key and bracket-closure consumers keep the original from/then
// set via policyTermClauseKeyword11779 so a quoted `"to"` list value is
// not reclassified as a clause boundary.
func policyTermMatchClauseKeyword16569(key string) bool {
	return policyTermClauseKeyword11779(key) || key == "to"
}

// appendInlineBracketedMatchValues11779 reads all values of a multi-value
// `from` leaf until a known leaf/action boundary. Bracket metadata determines
// whether a keyword belongs to a closed value list or an unclosed list.
func appendInlineBracketedMatchValues11779(
	dst, keys []string, bracketed, quoted []bool, i int, closed bool,
) ([]string, int, string) {
	if i+1 >= len(keys) {
		return dst, i, ""
	}
	sawBracketed := false
	for next := i + 1; next < len(keys); next++ {
		isBracketed := next < len(bracketed) && bracketed[next]
		isQuoted := next < len(quoted) && quoted[next]
		if isBracketed {
			sawBracketed = true
			if !closed && policyTermClauseKeyword11779(keys[next]) {
				return dst, next - 1, "list did not close before clause keyword"
			}
		}
		if !isQuoted && !isBracketed && policyTermInlineKeywords[keys[next]] {
			break
		}
		dst = append(dst, keys[next])
		i = next
	}
	if sawBracketed && !closed {
		return dst, i, "list did not close"
	}
	return dst, i, ""
}

// isPolicyTermCommunityActionOperand identifies a `then community` value that
// must not be mistaken for a bare route-filter marker.
func isPolicyTermCommunityActionOperand(keys []string, i int) bool {
	if i < 2 || keys[i-2] != "community" {
		return false
	}
	switch keys[i-1] {
	case "add", "delete", "set":
		return true
	default:
		return false
	}
}

// parsePolicyTermInlineKeys handles flat set syntax where remaining keys
// after the term name are inline key-value pairs like:
// "from", "protocol", "direct" or "from", "route-filter", "10.0.0.0/8", "exact"
// or "then", "accept" or "then", "next-hop", "192.0.2.1" or "then",
// "as-path-prepend", "65001"
func parsePolicyTermInlineKeys(term *PolicyTerm, keys []string, bracketed, quoted []bool, bracketedClosed bool) {
	parsePolicyTermInlineKeysWithStmt(term, nil, keys, bracketed, quoted, bracketedClosed)
}

func parsePolicyTermInlineKeysWithStmt(term *PolicyTerm, stmt *PolicyStatement, keys []string, bracketed, quoted []bool, bracketedClosed bool) {
	inFrom := false
	inStmtFrom := false
	inTo := false
	seenThen := false
	for i := 0; i < len(keys); i++ {
		if inStmtFrom {
			if keys[i] == "from" || keys[i] == "then" || keys[i] == "to" {
				inStmtFrom = false
			} else {
				continue
			}
		}
		if inTo {
			// #16569: first `to` predicate leaf is the recorded unknown;
			// skip its operands until the next clause keyword.
			if keys[i] == "from" || keys[i] == "then" || keys[i] == "to" {
				inTo = false
			} else {
				continue
			}
		}
		if inFrom && policyTermFromUnsupportedThenKeywords11779[keys[i]] {
			term.UnknownFrom = append(term.UnknownFrom, keys[i])
			i = skipUnknownPolicyTermFromTail11779(keys, i)
			continue
		}
		if seenThen && !inFrom && isPolicyThenFromWord12517(keys[i]) {
			recordPolicyThenTail12517(term, "then", keys[i])
		}
		if stmt != nil && !seenThen && keys[i] != "from" && keys[i] != "to" && keys[i] != "then" {
			continue
		}
		switch keys[i] {
		case "from":
			if stmt != nil {
				inStmtFrom = true
				inTo = false
				if i+1 >= len(keys) || keys[i+1] == "then" || keys[i+1] == "from" || keys[i+1] == "to" {
					stmt.UnknownFrom = append(stmt.UnknownFrom, policyFromMissingPredicate11779)
				} else {
					stmt.UnknownFrom = append(stmt.UnknownFrom, keys[i+1])
				}
				continue
			}
			inFrom = true
			if i+1 >= len(keys) || keys[i+1] == "then" || keys[i+1] == "from" || keys[i+1] == "to" {
				term.UnknownFrom = append(term.UnknownFrom, policyFromMissingPredicate11779)
			}
			continue
		case "to":
			inFrom = false
			inStmtFrom = false
			inTo = true
			if stmt != nil {
				if i+1 >= len(keys) || keys[i+1] == "then" || keys[i+1] == "from" || keys[i+1] == "to" {
					stmt.UnknownTo = append(stmt.UnknownTo, policyFromMissingPredicate11779)
				} else {
					stmt.UnknownTo = append(stmt.UnknownTo, keys[i+1])
				}
				continue
			}
			if i+1 >= len(keys) || keys[i+1] == "then" || keys[i+1] == "from" || keys[i+1] == "to" {
				term.UnknownTo = append(term.UnknownTo, policyFromMissingPredicate11779)
			} else {
				term.UnknownTo = append(term.UnknownTo, keys[i+1])
			}
			continue
		case "then":
			seenThen = true
			inFrom = false
			inStmtFrom = false
			inTo = false
			if i+1 < len(keys) {
				if keys[i+1] == "next" {
					i++
					value := ""
					if i+1 < len(keys) {
						i++
						value = keys[i]
					}
					recordPolicyNextAction11780(term, value)
					recordPolicyThenInlineTail12517(term, keys, i, "next", true)
					continue
				}
				if keys[i+1] == "next-hop" || keys[i+1] == "as-path-prepend" {
					// Let the normal operand case consume this key and its
					// value. Advancing here would make the loop skip the key.
					continue
				}
				if policyTermThenValueActions12513[keys[i+1]] {
					// #12513: likewise for the other value-carrying actions;
					// storing the keyword in term.Action dropped the value
					// (#8933). The main switch used to read the operand slot,
					// so a slot holding no operand still goes there: an eaten
					// `reject` would turn a deny into a fall-through permit,
					// and an eaten `protocol` would drop the match on tolerant
					// boot/sync. Skip only the action keyword and keep the
					// evidence for the strict gate.
					if value, missing := policyThenOperandMissing12513(keys, i+1); missing {
						i++
						recordInvalidPolicyThenOperand12513(term, keys[i], value)
					}
					continue
				}
				i++
				if keys[i] == "accept" || keys[i] == "reject" {
					term.Action = keys[i]
					term.TerminalActions = append(term.TerminalActions, term.Action)
					recordPolicyThenInlineTail12517(term, keys, i, term.Action, true)
				} else {
					// #12517: neither a dispatched value action nor a
					// terminal one. Unlike a braced statement, the packed
					// word has no boundary of its own: it lands in Action
					// and its operands fall through to the main switch.
					// Action keeps it so #11780 still reports a `then foo
					// next policy` conflict; the tail gate rejects it.
					if stmt == nil {
						term.Action = keys[i]
					} else if policyTermKnownUnmodelledThen16569[keys[i]] {
						term.UnknownThen = append(term.UnknownThen, keys[i])
					}
					recordPolicyThenTail12517(term, "then", keys[i])
				}
			}
		case "next":
			if !inFrom {
				value := ""
				if i+1 < len(keys) {
					i++
					value = keys[i]
				}
				recordPolicyNextAction11780(term, value)
				recordPolicyThenInlineTail12517(term, keys, i, "next", seenThen)
			}
		case "protocol":
			if stmt != nil {
				continue
			}
			// "from protocol [ bgp ospf static ]" — the lexer strips the
			// brackets, so every protocol arrives as a separate key. Consume
			// all consecutive values until the next clause keyword, so a
			// multi-protocol list keeps every protocol (not just the first).
			sawBracketed := false
			for i+1 < len(keys) {
				next := i + 1
				isBracketed := next < len(bracketed) && bracketed[next]
				isQuoted := next < len(quoted) && quoted[next]
				if isBracketed {
					sawBracketed = true
					if !bracketedClosed && policyTermClauseKeyword11779(keys[next]) {
						markMalformedPolicyFromList11779(term, "protocol", "list did not close before clause keyword")
						break
					}
				} else if isQuoted || !policyTermInlineKeywords[keys[next]] {
					i++
					term.FromProtocols = append(term.FromProtocols, keys[i])
					continue
				} else {
					break
				}
				i++
				term.FromProtocols = append(term.FromProtocols, keys[i])
			}
			if sawBracketed && !bracketedClosed {
				markMalformedPolicyFromList11779(term, "protocol", "list did not close")
			}
		case "prefix-list":
			if stmt != nil {
				continue
			}
			var badClause string
			term.PrefixList, i, badClause = appendInlineBracketedMatchValues11779(
				term.PrefixList, keys, bracketed, quoted, i, bracketedClosed)
			if badClause != "" {
				markMalformedPolicyFromList11779(term, "prefix-list", badClause)
			}
		case "route-filter":
			if stmt != nil {
				continue
			}
			if i+2 < len(keys) {
				rf := &RouteFilter{
					Prefix:    keys[i+1],
					MatchType: keys[i+2],
				}
				// "upto"/"prefix-length-range"/"through" carry a trailing
				// argument token at keys[i+3] (a "/N" length, a "/lo-/hi"
				// range, or a CIDR prefix). Consume it only when present so
				// the next clause keyword is not misread as a value.
				// (#2072/#2525 — belt-and-suspenders: the inline path is not
				// reached for route-filter under the current schema, which
				// always nests "from" as a child node, but keep it correct in
				// case dispatch ever changes.)
				consumed := 2
				if i+3 < len(keys) {
					switch rf.MatchType {
					case "upto":
						if argTok := keys[i+3]; !policyTermInlineKeywords[argTok] {
							rf.UptoToken = argTok
							if n, ok := parseRouteFilterLen(argTok); ok {
								rf.UptoLen = n
								consumed = 3
							}
						}
					case "prefix-length-range":
						if lo, hi, ok := parseRouteFilterRange(keys[i+3]); ok {
							rf.RangeLow = lo
							rf.RangeHigh = hi
							consumed = 3
						}
					case "through":
						rf.ThroughPrefix = keys[i+3]
						consumed = 3
					}
				}
				term.RouteFilters = append(term.RouteFilters, rf)
				i += consumed
			} else if inFrom || !isPolicyTermCommunityActionOperand(keys, i) {
				// A term-line tail is outside the schema walk. Preserve the
				// bare marker so the strict #11779 gate rejects it rather than
				// compiling a match-all permit. A marker immediately following
				// `then community add|delete|set` is its action value, not a
				// `from` marker; all other bare markers are retained regardless
				// of their position in the term line (#12067 review: NEW-2).
				term.UnknownFrom = append(term.UnknownFrom, "route-filter")
			}
		case "next-hop":
			term.hasNextHopOperand12070 = true
			if i+1 < len(keys) {
				i++
				term.NextHop = keys[i]
				// The schema rejects non-keyword tokens beyond the typed
				// next-hop operand. Compact/term-line Keys bypass that walk,
				// so retain the first tail operand for the compiled strict
				// gate rather than silently accepting a display-set command
				// that cannot be reloaded. Quoted tails are candidates too:
				// display-set strips the quotes and emits the R5-F1 shape.
				// Scan without consuming: a then-side from-word such as
				// `protocol` must still reach the main-loop from-match cases
				// so tolerant boot/sync keeps master's interpretation
				// (#12070 R6-F1).
				if next := i + 1; next < len(keys) && !policyTermThenInlineKeywords[keys[next]] {
					term.invalidNextHopExtra12070 = true
					term.invalidNextHopExtraValue12070 = keys[next]
				}
			}
		case "load-balance":
			if v, ok := policyThenScalarOperand12513(term, keys, &i); ok {
				if v == "" {
					recordInvalidPolicyThenOperand12513(term, "load-balance", "")
				} else {
					term.LoadBalance = v
				}
			}
			recordPolicyThenInlineTail12517(term, keys, i, "load-balance", seenThen)
		case "local-preference":
			if v, ok := policyThenScalarOperand12513(term, keys, &i); ok {
				if n, err := strconv.Atoi(v); err == nil {
					term.LocalPreference = n
					term.HasLocalPreference = true
				} else {
					recordInvalidPolicyThenOperand12513(term, "local-preference", v)
				}
			}
			recordPolicyThenInlineTail12517(term, keys, i, "local-preference", seenThen)
		case "metric":
			if v, ok := policyThenScalarOperand12513(term, keys, &i); ok {
				if n, err := strconv.Atoi(v); err == nil {
					term.Metric = n
					term.HasMetric = true
				} else {
					recordInvalidPolicyThenOperand12513(term, "metric", v)
				}
			}
			recordPolicyThenInlineTail12517(term, keys, i, "metric", seenThen)
		case "metric-type":
			if v, ok := policyThenScalarOperand12513(term, keys, &i); ok {
				// MetricType 0 means "not set", so an authored 0 stays
				// evidence for the strict 1..2 check instead.
				if n, err := strconv.Atoi(v); err == nil && n != 0 {
					term.MetricType = n
				} else {
					recordInvalidPolicyThenOperand12513(term, "metric-type", v)
				}
			}
			recordPolicyThenInlineTail12517(term, keys, i, "metric-type", seenThen)
		case "community":
			if inFrom {
				var badClause string
				term.FromCommunity, i, badClause = appendInlineBracketedMatchValues11779(
					term.FromCommunity, keys, bracketed, quoted, i, bracketedClosed)
				if badClause != "" {
					markMalformedPolicyFromList11779(term, "community", badClause)
				}
				continue
			}
			// `then community` may carry an operation keyword
			// (add|delete|set|none) followed by its value: one token, or a
			// whole bracketed list. The term-line dispatch (#12513) and
			// compact or term-line `then accept community ...` tails reach
			// this case; block and flat-set spellings use the child path.
			if i+1 >= len(keys) {
				recordInvalidPolicyThenOperand12513(term, "community", "")
				continue
			}
			switch op := keys[i+1]; op {
			case "none":
				applyCommunityAction(term, []string{op})
				i++
				recordPolicyThenInlineTail12517(term, keys, i, "community", seenThen)
			case "add", "delete", "set":
				i++
				if i+1 >= len(keys) {
					recordInvalidPolicyThenOperand12513(term, "community", "")
					continue
				}
				var vals []string
				vals, i = readPolicyThenCommunityValues12513(term, append(make([]string, 0, 2), op), keys, bracketed, i+1)
				applyCommunityAction(term, vals)
				recordPolicyThenInlineTail12517(term, keys, i, "community", seenThen)
			default:
				var vals []string
				vals, i = readPolicyThenCommunityValues12513(term, nil, keys, bracketed, i+1)
				applyCommunityAction(term, vals)
				recordPolicyThenInlineTail12517(term, keys, i, "community", seenThen)
			}
		case "as-path":
			if stmt != nil {
				continue
			}
			var badClause string
			term.FromASPath, i, badClause = appendInlineBracketedMatchValues11779(
				term.FromASPath, keys, bracketed, quoted, i, bracketedClosed)
			if badClause != "" {
				markMalformedPolicyFromList11779(term, "as-path", badClause)
			}
		case "as-path-prepend":
			term.hasASPathPrependOperand12070 = true
			// Other policy keywords such as `tag` and `area` remain prepend
			// operands so the strict gate rejects them rather than erasing the
			// clause. From-match words are different: the main switch interprets
			// them as matches even after `then`. Stop before them without
			// consuming, retain compiler-only invalid-tail evidence for strict
			// validation, and preserve the match on tolerant paths (R7-F1).
			// Quoted/bracketed then-action words likewise remain visible to the
			// main switch as actions instead of being absorbed (R7-N1/M35).
			for i+1 < len(keys) {
				next := i + 1
				if policyTermFromMatchInlineKeywords12070[keys[next]] {
					term.invalidASPathPrependExtra12070 = true
					term.invalidASPathPrependExtraValue12070 = keys[next]
					break
				}
				quotedValue := next < len(quoted) && quoted[next]
				bracketedValue := next < len(bracketed) && bracketed[next]
				if (quotedValue || bracketedValue) && policyTermThenInlineKeywords[keys[next]] {
					if isQuotedThenNextHopReject12517(keys, quoted, bracketed, next) {
						term.quotedThenNextHopReject12517 = true
					}
					term.invalidASPathPrependExtra12070 = true
					term.invalidASPathPrependExtraValue12070 = keys[next]
					break
				}
				if !quotedValue && !bracketedValue && policyTermThenInlineKeywords[keys[next]] {
					break
				}
				i = next
				term.ASPathPrepend = appendPolicyASPathPrependOperand(term.ASPathPrepend, keys[i])
			}
		case "origin":
			if v, ok := policyThenScalarOperand12513(term, keys, &i); ok {
				if v == "" {
					recordInvalidPolicyThenOperand12513(term, "origin", "")
				} else {
					term.Origin = v
				}
			}
			recordPolicyThenInlineTail12517(term, keys, i, "origin", seenThen)
		case "accept":
			if !inFrom {
				term.Action = "accept"
				term.TerminalActions = append(term.TerminalActions, "accept")
				if seenThen {
					recordPolicyThenInlineTail12517(term, keys, i, "accept", true)
				}
			}
		case "reject":
			if !inFrom {
				term.Action = "reject"
				term.TerminalActions = append(term.TerminalActions, "reject")
				if seenThen {
					recordPolicyThenInlineTail12517(term, keys, i, "reject", true)
				}
			}
		default:
			if inFrom {
				term.UnknownFrom = append(term.UnknownFrom, keys[i])
				i = skipUnknownPolicyTermFromTail11779(keys, i)
			}
		}
	}
	if term.quotedThenNextHopReject12517 {
		term.Action = "reject"
	}
}

// mainRIBTableID is the Linux main routing table (RT_TABLE_MAIN). It mirrors
// pkg/routing.mainTableID; the two MUST agree on which import-rib targets are
// "main" so the commit-time warn and the runtime applier classify a rib-group
// import the same way (#3876).
const mainRIBTableID = 254

// mergeRibGroupDefinition accumulates import-rib entries from repeated blocks
// into the first definition, matching the union produced by flat-set syntax.
// Repeats across separate routing-options roots are also announced to the user.
func mergeRibGroupDefinition(ribGroups map[string]*RibGroup, next *RibGroup, warnings *[]string) {
	if next == nil {
		return
	}
	if first := ribGroups[next.Name]; first != nil {
		first.ImportRibs = append(first.ImportRibs, next.ImportRibs...)
		if warnings != nil {
			*warnings = append(*warnings, duplicateBlockMergeWarning9023(duplicateBlockMerge9023{
				kind: duplicateBlockMergeNamed9023, parent: "rib-groups", name: next.Name,
			}))
		}
		return
	}
	ribGroups[next.Name] = next
}

// compileRibGroup builds one RibGroup from the AST node that carries its body.
//
// It exists because compileRoutingOptions reaches a rib-group by TWO arms — the
// named-instance arm and the direct-child arm — which held byte-identical
// import-rib readers. #7126 records the hazard that duplication creates: a fix
// landing in only one arm leaves the defect in the other spelling, and nothing
// in the compiler would say so. There is now one body, so the two arms cannot
// disagree.
//
// `import-rib` is the inter-VRF route-leak membership list, so a dropped entry
// is not cosmetic: the rib-group pulls routes into one table instead of two and
// the second table's leak simply never happens, with no diagnostic, while
// `show configuration` renders the full list back. Two strict/warning
// validators also iterate ImportRibs (compiler_validate_warn_routing.go,
// compiler_validate_strict_routing.go), so a truncated list also narrows what
// those checks can see.
//
// Two reads had to widen together (#7126):
//
//   - FindChildren, not FindChild. Repeated hierarchical statements
//     (`import-rib inet.0; import-rib inet.2;`) land as SIBLING nodes and only
//     the first was ever consulted, so that spelling dropped every rib past the
//     first even though the flat-set repeated spelling — which files the same
//     configuration as CHILDREN of one node — accumulated correctly.
//   - plainListValues, not Keys[1:] plus each child's Name(). The old read
//     already covered both sides of the AST exactly as CLAUDE.md prescribes and
//     still dropped, because `set … import-rib [ inet.0 inet.2 ]` puts EVERY
//     rib on ONE child's Keys and Name() is Keys[0]. See plainListValues.
//
// The old reader also skipped literal "[" / "]" tokens. That guard was
// unreachable: the lexer strips brackets on both the hierarchical and the
// flat-set path (verified against the parsed ASTs — `import-rib [ inet.0
// inet.2 ]` yields Keys=["import-rib","inet.0","inet.2"] with no bracket
// token), which is why every other #2419 reader in this package omits it.

func compileRibGroup(name string, node *Node) *RibGroup {
	rg := &RibGroup{Name: name}
	for _, irNode := range node.FindChildren("import-rib") {
		rg.ImportRibs = append(rg.ImportRibs, plainListValues(irNode)...)
	}
	// A compact rib-group instance can carry `import-rib` and its values on
	// the instance node itself (Keys=[NAME, "import-rib", ...]).
	tail := instanceValueTail(node, name)
	if len(tail) >= 2 && tail[0] == "import-rib" {
		rg.ImportRibs = append(rg.ImportRibs, tail[1:]...)
	}
	return rg
}

// ribTargetKind classifies a rib-group import-rib name against a source
// instance for the #3876 per-prefix leak. It mirrors pkg/routing.resolveRibTable
// (via RibInstanceFromName, the shared exact-suffix matcher) and returns:
//   - "main": the main table (inet.0 / inet6.0) — the Phase-1 leak target.
//   - "self": the source instance's own rib (no leak needed).
//   - "vrf":  another DEFINED instance's rib — a VRF→VRF import, deferred to
//     Phase 2 (warned, not installed).
//   - "unknown": an unresolvable name (the strict gate rejects it at commit;
//     the applier skips it — #2226).
func ribTargetKind(ribName, selfInstance string, definedInstances map[string]bool) string {
	if ribName == "inet.0" || ribName == "inet6.0" {
		return "main"
	}
	if instance, ok := RibInstanceFromName(ribName); ok {
		if instance == selfInstance {
			return "self"
		}
		if definedInstances[instance] {
			return "vrf"
		}
	}
	return "unknown"
}

// RoutingInstanceConnectedPrefixes derives the statically configured connected
// network prefixes for every routing instance. Prefixes are masked through
// ConnectedNetworkPrefix, the same derivation the userspace FIB uses for
// connected routes. Callers split the mixed IPv4/IPv6 list by family.
//
// Dynamic DHCP addresses are intentionally absent: they cannot be enumerated
// during config apply.
func RoutingInstanceConnectedPrefixes(cfg *Config) map[string][]string {
	out := make(map[string][]string)
	if cfg == nil {
		return out
	}
	for _, ri := range cfg.RoutingInstances {
		if ri == nil || ri.Name == "" {
			continue
		}
		var prefixes []string
		for _, member := range ri.Interfaces {
			// A disabled interface is administratively inactive even though
			// its configured unit addresses remain in the typed config. Do not
			// publish those prefixes to rib-group derivation (the same set is
			// used to install connected routes and leak rules).
			memberBase := cfg.SplitInterfaceUnitRef(member).Base
			if iface := cfg.Interfaces.Interfaces[memberBase]; iface != nil && iface.Disable {
				continue
			}
			// #9809: every configured unit of a bare member, as the FIB binds it.
			// #20228: unit-level disable suppresses connected-prefix derivation
			// just like interface-level disable.
			for _, mu := range RoutingInstanceMemberUnits(cfg, member) {
				if mu.Disable {
					continue
				}
				for _, addr := range mu.Addresses {
					if prefix, _, ok := ConnectedNetworkPrefix(addr); ok {
						prefixes = append(prefixes, prefix)
					}
				}
			}
		}
		if len(prefixes) > 0 {
			out[ri.Name] = prefixes
		}
	}
	return out
}

// RibGroupConnectedPrefixes returns the sorted, duplicate-free
// connected-prefix subset whose instances configure interface-routes
// rib-groups. It is the #3876 per-prefix leak set and the source for #11062
// reciprocal peer-prefix matching.
func RibGroupConnectedPrefixes(cfg *Config) map[string][]string {
	out := RoutingInstanceConnectedPrefixes(cfg)
	if cfg == nil {
		return out
	}
	for _, ri := range cfg.RoutingInstances {
		if ri == nil {
			continue
		}
		if ri.Name == "" || (ri.InterfaceRoutesRibGroup == "" && ri.InterfaceRoutesRibGroupV6 == "") {
			delete(out, ri.Name)
		}
	}
	for name, prefixes := range out {
		slices.Sort(prefixes)
		out[name] = slices.Compact(prefixes)
	}
	return out
}

// policyStatementThenSchema8939 / policyTermThenSchema8939 resolve the two
// `then` containers under `policy-options policy-statement`. Both share
// policyThenChildren (#19331) and packedFlatRun: true while remaining distinct
// schema nodes so pointer-identity checks (#12516, #12674, #14425, #14433)
// distinguish statement-level from term-level `then`.
func policyStatementThenSchema8939() *schemaNode {
	return refPolicyStatementInstanceThen.resolve()
}

func policyTermThenSchema8939() *schemaNode {
	return refPolicyTermThen.resolve()
}
