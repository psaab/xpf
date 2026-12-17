package config

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
)

// mplsIdentityLookups counts identity lookup steps during MPLS LSP and
// label-route compilation so tests can verify O(1) per-insertion scaling
// (#20906).
var mplsIdentityLookups atomic.Int64

// mplsCompileIndex holds compile-local O(1) lookup maps beside the ordered
// MPLSConfig slices so compiling N distinct LSPs or label-routes across
// multiple blocks/roots scales linearly without retaining index state on
// MPLSConfig (#20906).
type mplsCompileIndex struct {
	lspByName    map[string]*MPLSLSPConfig
	routeByLabel map[uint32]*MPLSLabelRoute
	ifaceSet     map[string]struct{}
}

func newMPLSCompileIndex(cfg *MPLSConfig) *mplsCompileIndex {
	idx := &mplsCompileIndex{
		lspByName:    make(map[string]*MPLSLSPConfig),
		routeByLabel: make(map[uint32]*MPLSLabelRoute),
		ifaceSet:     make(map[string]struct{}),
	}
	if cfg != nil {
		for _, s := range cfg.Interfaces {
			idx.ifaceSet[s] = struct{}{}
		}
		for _, lsp := range cfg.LSPs {
			if lsp != nil {
				idx.lspByName[lsp.Name] = lsp
			}
		}
		for _, lr := range cfg.LabelRoutes {
			if lr != nil {
				idx.routeByLabel[lr.InLabel] = lr
			}
		}
	}
	return idx
}

// compileProtocolsMPLS compiles all `protocols mpls { ... }` containers in
// author order into proto.MPLS (#20607).
func compileProtocolsMPLS(node *Node, proto *ProtocolsConfig) error {
	return compileProtocolsMPLSWithIndex(node, proto, nil)
}

func compileProtocolsMPLSWithIndex(node *Node, proto *ProtocolsConfig, idx *mplsCompileIndex) error {
	mplsNodes := node.FindChildren("mpls")
	if len(mplsNodes) == 0 {
		return nil
	}
	if idx == nil {
		idx = newMPLSCompileIndex(proto.MPLS)
	}
	for _, mplsNode := range mplsNodes {
		if err := compileMPLSWithIndex(mplsNode, &proto.MPLS, idx); err != nil {
			return err
		}
	}
	return nil
}

// compileMPLS compiles either `protocols mpls` or top-level `mpls` into *dst.
// Action completeness for split label-routes is checked in validateMPLSConfig
// after all roots have merged (#20721).
func compileMPLS(node *Node, dst **MPLSConfig) error {
	return compileMPLSWithIndex(node, dst, nil)
}

func compileMPLSWithIndex(node *Node, dst **MPLSConfig, idx *mplsCompileIndex) error {
	if node == nil {
		return nil
	}
	if *dst == nil {
		*dst = &MPLSConfig{}
	}
	cfg := *dst
	if idx == nil {
		idx = newMPLSCompileIndex(cfg)
	}

	for _, child := range bodyViewOf(node, schemaMPLS).Children() {
		switch child.Name() {
		case "interface":
			for _, tok := range extractMPLSValues(child) {
				if tok == "" {
					continue
				}
				if _, dup := idx.ifaceSet[tok]; !dup {
					idx.ifaceSet[tok] = struct{}{}
					cfg.Interfaces = append(cfg.Interfaces, tok)
				}
			}
		case "label-switched-path":
			for _, inst := range namedInstances([]*Node{child}) {
				lsp, err := compileMPLSLSP(inst.name, inst.node)
				if err != nil {
					return err
				}
				if err := mergeOrAppendLSPIndexed(cfg, idx, lsp); err != nil {
					return err
				}
			}
		case "label-route":
			for _, inst := range namedInstances([]*Node{child}) {
				lr, err := compileMPLSLabelRoute(inst.name, inst.node)
				if err != nil {
					return err
				}
				if err := mergeOrAppendLabelRouteIndexed(cfg, idx, lr); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func compileMPLSLSP(name string, node *Node) (*MPLSLSPConfig, error) {
	lsp := &MPLSLSPConfig{Name: name}
	lspSchema := schemaMPLS.children["label-switched-path"]
	for _, prop := range hoistAndSplitRun8939(bodyViewOf(node, lspSchema).Children(), lspSchema) {
		switch prop.Name() {
		case "to":
			lsp.To = nodeVal(prop)
		case "next-hop":
			nh := nodeVal(prop)
			if nh != "" {
				if err := ValidateMPLSNextHop(nh); err != nil {
					return nil, fmt.Errorf("label-switched-path %s: %w", name, err)
				}
			}
			lsp.NextHop = nh
		case "interface":
			lsp.Interface = nodeVal(prop)
		case "label", "out-labels":
			labels, err := parseMPLSImpositionLabelTokens(extractMPLSValues(prop))
			if err != nil {
				return nil, fmt.Errorf("label-switched-path %s: %w", name, err)
			}
			lsp.OutLabels = append(lsp.OutLabels, labels...)
		case "ttl-mode":
			lsp.TTLMode = strings.ToLower(nodeVal(prop))
		}
	}
	if len(lsp.OutLabels) > MaxMPLSStackDepth {
		return nil, fmt.Errorf("label-switched-path %s: label stack depth %d exceeds maximum %d", name, len(lsp.OutLabels), MaxMPLSStackDepth)
	}
	return lsp, nil
}

func compileMPLSLabelRoute(labelStr string, node *Node) (*MPLSLabelRoute, error) {
	inLabel, err := parseMPLSLocalLabelToken(labelStr)
	if err != nil {
		return nil, fmt.Errorf("label-route %q: %w", labelStr, err)
	}
	lr := &MPLSLabelRoute{
		InLabel: inLabel,
		Source:  "static",
	}

	lrSchema := schemaMPLS.children["label-route"]
	for _, prop := range hoistAndSplitRun8939(bodyViewOf(node, lrSchema).Children(), lrSchema) {
		switch prop.Name() {
		case "swap":
			labels, err := parseMPLSOutLabelTokens(extractMPLSValues(prop))
			if err != nil {
				return nil, fmt.Errorf("label-route %d swap: %w", inLabel, err)
			}
			if lr.Action != "" && lr.Action != "swap" {
				return nil, fmt.Errorf("label-route %d: conflicting actions %q and \"swap\"", inLabel, lr.Action)
			}
			lr.Action = "swap"
			lr.OutLabels = append(lr.OutLabels, labels...)
		case "php":
			if lr.Action != "" && lr.Action != "php" {
				return nil, fmt.Errorf("label-route %d: conflicting actions %q and \"php\"", inLabel, lr.Action)
			}
			lr.Action = "php"
			lr.OutLabels = nil
		case "pop":
			if lr.Action != "" && lr.Action != "pop" && lr.Action != "vrf-pop" {
				return nil, fmt.Errorf("label-route %d: conflicting actions %q and \"pop\"", inLabel, lr.Action)
			}
			if lr.Action == "" {
				lr.Action = "pop"
			}
		case "vrf":
			if lr.Action != "" && lr.Action != "vrf-pop" && lr.Action != "pop" {
				return nil, fmt.Errorf("label-route %d: conflicting actions %q and \"vrf\"", inLabel, lr.Action)
			}
			lr.Action = "vrf-pop"
			lr.Table = nodeVal(prop)
		case "table":
			lr.Table = nodeVal(prop)
			if lr.Action == "" || lr.Action == "pop" {
				lr.Action = "vrf-pop"
			}
		case "payload":
			lr.Payload = strings.ToLower(nodeVal(prop))
		case "next-hop":
			for _, tok := range extractMPLSValues(prop) {
				if err := ValidateMPLSNextHop(tok); err != nil {
					return nil, fmt.Errorf("label-route %d: %w", inLabel, err)
				}
				lr.NextHops = append(lr.NextHops, tok)
			}
		case "interface":
			lr.EgressInterfaces = append(lr.EgressInterfaces, extractMPLSValues(prop)...)
		case "weight":
			for _, tok := range extractMPLSValues(prop) {
				w, err := strconv.ParseUint(tok, 10, 16)
				if err != nil || w == 0 {
					return nil, fmt.Errorf("label-route %d: invalid weight %q", inLabel, tok)
				}
				lr.Weights = append(lr.Weights, uint16(w))
			}
		case "ttl-mode":
			lr.TTLMode = strings.ToLower(nodeVal(prop))
		case "exp":
			v, err := strconv.ParseUint(nodeVal(prop), 10, 8)
			if err != nil || v > 7 {
				return nil, fmt.Errorf("label-route %d: invalid exp %q (expected 0..7)", inLabel, nodeVal(prop))
			}
			exp := uint8(v)
			lr.ExpOverride = &exp
		}
	}

	if err := normalizeSwapLabelStack(lr); err != nil {
		return nil, err
	}
	return lr, nil
}

// normalizeSwapLabelStack normalizes single implicit-null `swap 3` to `php`,
// rejects implicit-null `3` inside multi-label stacks, and enforces MaxMPLSStackDepth.
func normalizeSwapLabelStack(lr *MPLSLabelRoute) error {
	if lr.Action != "swap" || len(lr.OutLabels) == 0 {
		return nil
	}
	if len(lr.OutLabels) > MaxMPLSStackDepth {
		return fmt.Errorf("label-route %d: swap label stack depth %d exceeds maximum %d", lr.InLabel, len(lr.OutLabels), MaxMPLSStackDepth)
	}
	hasImplicitNull := false
	allImplicitNull := true
	for _, l := range lr.OutLabels {
		if l == 3 {
			hasImplicitNull = true
		} else {
			allImplicitNull = false
		}
	}
	if allImplicitNull {
		lr.Action = "php"
		lr.OutLabels = nil
		return nil
	}
	if hasImplicitNull {
		return fmt.Errorf("label-route %d: implicit-null label 3 cannot be combined with other labels in a swap stack", lr.InLabel)
	}
	return nil
}

// parseStaticRouteLabels extracts valid outgoing MPLS imposition labels and any
// invalid tokens from a `label [ ... ]` node under `routing-options static route <prefix>`.
func parseStaticRouteLabels(prop *Node) ([]uint32, []string) {
	var valid []uint32
	var bad []string
	for _, tok := range extractMPLSValues(prop) {
		lbl, err := parseMPLSImpositionLabelToken(tok)
		if err != nil {
			bad = append(bad, tok)
			continue
		}
		valid = append(valid, lbl)
	}
	return valid, bad
}

func extractMPLSValues(node *Node) []string {
	var vals []string
	if len(node.Keys) > 1 {
		vals = append(vals, node.Keys[1:]...)
	}
	for _, c := range node.Children {
		for _, k := range c.Keys {
			if k != "" {
				vals = append(vals, k)
			}
		}
	}
	return vals
}

func parseMPLSOutLabelTokens(toks []string) ([]uint32, error) {
	var out []uint32
	for _, tok := range toks {
		if err := ValidateMPLSOutLabel(tok); err != nil {
			return nil, err
		}
		n, _ := strconv.ParseUint(tok, 10, 32)
		out = append(out, uint32(n))
	}
	return out, nil
}

func parseMPLSImpositionLabelTokens(toks []string) ([]uint32, error) {
	var out []uint32
	for _, tok := range toks {
		lbl, err := parseMPLSImpositionLabelToken(tok)
		if err != nil {
			return nil, err
		}
		out = append(out, lbl)
	}
	return out, nil
}

func parseMPLSImpositionLabelToken(tok string) (uint32, error) {
	if err := ValidateMPLSImpositionLabel(tok); err != nil {
		return 0, err
	}
	n, _ := strconv.ParseUint(tok, 10, 32)
	return uint32(n), nil
}

func parseMPLSLocalLabelToken(tok string) (uint32, error) {
	if err := ValidateMPLSLocalLabel(tok); err != nil {
		return 0, err
	}
	n, _ := strconv.ParseUint(tok, 10, 32)
	return uint32(n), nil
}

func appendUniqueMPLSString(slice *[]string, val string) {
	if val == "" {
		return
	}
	for _, existing := range *slice {
		if existing == val {
			return
		}
	}
	*slice = append(*slice, val)
}

func mergeOrAppendLSPIndexed(cfg *MPLSConfig, idx *mplsCompileIndex, lsp *MPLSLSPConfig) error {
	mplsIdentityLookups.Add(1)
	if existing, ok := idx.lspByName[lsp.Name]; ok {
		if lsp.To != "" {
			existing.To = lsp.To
		}
		if lsp.NextHop != "" {
			existing.NextHop = lsp.NextHop
		}
		if lsp.Interface != "" {
			existing.Interface = lsp.Interface
		}
		if len(lsp.OutLabels) > 0 {
			existing.OutLabels = append(existing.OutLabels, lsp.OutLabels...)
			if len(existing.OutLabels) > MaxMPLSStackDepth {
				return fmt.Errorf("label-switched-path %s: label stack depth %d exceeds maximum %d", lsp.Name, len(existing.OutLabels), MaxMPLSStackDepth)
			}
		}
		if lsp.TTLMode != "" {
			existing.TTLMode = lsp.TTLMode
		}
		return nil
	}
	idx.lspByName[lsp.Name] = lsp
	cfg.LSPs = append(cfg.LSPs, lsp)
	return nil
}

func mergeOrAppendLabelRouteIndexed(cfg *MPLSConfig, idx *mplsCompileIndex, lr *MPLSLabelRoute) error {
	mplsIdentityLookups.Add(1)
	if existing, ok := idx.routeByLabel[lr.InLabel]; ok {
		if existing.Action != "" && lr.Action != "" && existing.Action != lr.Action {
			return fmt.Errorf("label-route %d: conflicting duplicate actions %q and %q", lr.InLabel, existing.Action, lr.Action)
		}
		if lr.Action != "" {
			existing.Action = lr.Action
		}
		if len(lr.OutLabels) > 0 {
			existing.OutLabels = append([]uint32(nil), lr.OutLabels...)
		}
		if len(lr.NextHops) > 0 {
			existing.NextHops = append(existing.NextHops, lr.NextHops...)
		}
		if len(lr.EgressInterfaces) > 0 {
			existing.EgressInterfaces = append(existing.EgressInterfaces, lr.EgressInterfaces...)
		}
		if len(lr.Weights) > 0 {
			existing.Weights = append(existing.Weights, lr.Weights...)
		}
		if lr.Table != "" {
			existing.Table = lr.Table
		}
		if lr.Payload != "" {
			existing.Payload = lr.Payload
		}
		if lr.TTLMode != "" {
			existing.TTLMode = lr.TTLMode
		}
		if lr.ExpOverride != nil {
			exp := *lr.ExpOverride
			existing.ExpOverride = &exp
		}
		if lr.Source != "" {
			existing.Source = lr.Source
		}
		return normalizeSwapLabelStack(existing)
	}
	idx.routeByLabel[lr.InLabel] = lr
	cfg.LabelRoutes = append(cfg.LabelRoutes, lr)
	return nil
}

// finalizeMPLSConfig folds `interfaces <if> unit <u> family mpls` enablement
// into `cfg.Protocols.MPLS`, sorting interfaces, label routes, and LSPs
// deterministically.
func finalizeMPLSConfig(cfg *Config) {
	if cfg == nil {
		return
	}
	var mplsIfaces []string
	for ifName, iface := range cfg.Interfaces.Interfaces {
		if iface == nil || iface.Disable {
			continue
		}
		for unitNum, unit := range iface.Units {
			if unit == nil || unit.Disable || !unit.FamilyMPLS {
				continue
			}
			logical := fmt.Sprintf("%s.%d", ifName, unitNum)
			appendUniqueMPLSString(&mplsIfaces, logical)
		}
	}

	if len(mplsIfaces) > 0 && cfg.Protocols.MPLS == nil {
		cfg.Protocols.MPLS = &MPLSConfig{}
	}
	if cfg.Protocols.MPLS == nil {
		return
	}
	for _, name := range mplsIfaces {
		appendUniqueMPLSString(&cfg.Protocols.MPLS.Interfaces, name)
	}
	sort.Strings(cfg.Protocols.MPLS.Interfaces)
	sort.Slice(cfg.Protocols.MPLS.LabelRoutes, func(i, j int) bool {
		return cfg.Protocols.MPLS.LabelRoutes[i].InLabel < cfg.Protocols.MPLS.LabelRoutes[j].InLabel
	})
	sort.Slice(cfg.Protocols.MPLS.LSPs, func(i, j int) bool {
		return cfg.Protocols.MPLS.LSPs[i].Name < cfg.Protocols.MPLS.LSPs[j].Name
	})
}

// validateMPLSConfig validates cross-section MPLS invariants after P5 derivations:
// static-route imposition labels, swap/PHP nexthop presence and parallel slice
// arity, VRF existence for `vrf-pop` targets, and static LSP completeness
// (#20415). Strict commits fail closed; tolerant loads/peer-syncs (#1960,
// #20119) warn and quarantine only the offending label-route, syntactically
// invalid LSP, or static-route label stack so unrelated forwarding
// configuration still boots cleanly, while retaining incomplete static LSPs
// with a warning so `show mpls lsp` renders them inactive and the dataplane
// logs on skip.
func validateMPLSConfig(cfg *Config, tolerant bool) ([]string, error) {
	if cfg == nil {
		return nil, nil
	}
	var warnings []string
	checkStatic := func(scope string, routes *[]*StaticRoute) error {
		kept, warns, err := validateStaticRouteLabels(scope, *routes, tolerant)
		if err != nil {
			return err
		}
		if tolerant {
			*routes = kept
		}
		warnings = append(warnings, warns...)
		return nil
	}
	if err := checkStatic("routing-options static", &cfg.RoutingOptions.StaticRoutes); err != nil {
		return nil, err
	}
	if err := checkStatic("routing-options rib inet6.0 static", &cfg.RoutingOptions.Inet6StaticRoutes); err != nil {
		return nil, err
	}
	knownVRFs := make(map[string]struct{}, len(cfg.RoutingInstances))
	for _, ri := range cfg.RoutingInstances {
		if ri == nil {
			continue
		}
		knownVRFs[ri.Name] = struct{}{}
		if err := checkStatic("routing-instances "+ri.Name+" static", &ri.StaticRoutes); err != nil {
			return nil, err
		}
		if err := checkStatic("routing-instances "+ri.Name+" inet6 static", &ri.Inet6StaticRoutes); err != nil {
			return nil, err
		}
	}
	if cfg.Protocols.MPLS == nil {
		return warnings, nil
	}
	var keptLabelRoutes []*MPLSLabelRoute
	for _, lr := range cfg.Protocols.MPLS.LabelRoutes {
		if lr == nil {
			continue
		}
		if err := validateMPLSLabelRoute(lr, knownVRFs); err != nil {
			if !tolerant {
				return nil, err
			}
			warnings = append(warnings, fmt.Sprintf("protocols mpls %v (downgraded to warning on tolerant path; label-route %d quarantined)", err, lr.InLabel))
			continue
		}
		if tolerant {
			keptLabelRoutes = append(keptLabelRoutes, lr)
		}
	}
	if tolerant {
		cfg.Protocols.MPLS.LabelRoutes = keptLabelRoutes
	}
	var keptLSPs []*MPLSLSPConfig
	for _, lsp := range cfg.Protocols.MPLS.LSPs {
		if lsp == nil {
			continue
		}
		var lspErr error
		if len(lsp.OutLabels) > MaxMPLSStackDepth {
			lspErr = fmt.Errorf("label-switched-path %s: label stack depth %d exceeds maximum %d", lsp.Name, len(lsp.OutLabels), MaxMPLSStackDepth)
		} else if lsp.To != "" {
			if err := ValidateMPLSLSPDestination(lsp.To); err != nil {
				lspErr = fmt.Errorf("label-switched-path %s: %w", lsp.Name, err)
			}
		}
		if lspErr == nil && lsp.NextHop != "" {
			if err := ValidateMPLSNextHop(lsp.NextHop); err != nil {
				lspErr = fmt.Errorf("label-switched-path %s: %w", lsp.Name, err)
			}
		}
		if lspErr != nil {
			if !tolerant {
				return nil, lspErr
			}
			warnings = append(warnings, fmt.Sprintf("protocols mpls %v (downgraded to warning on tolerant path; label-switched-path %q quarantined)", lspErr, lsp.Name))
			continue
		}
		if msg := incompleteStaticMPLSLSPMessage(lsp); msg != "" {
			if !tolerant {
				return nil, fmt.Errorf("%s", msg)
			}
			warnings = append(warnings, msg)
		}
		if tolerant {
			keptLSPs = append(keptLSPs, lsp)
		}
	}
	if tolerant {
		cfg.Protocols.MPLS.LSPs = keptLSPs
	}
	return warnings, nil
}

// incompleteStaticMPLSLSPMessage reports the missing static-LSP requirements
// for lsp, or "" if lsp is complete enough to install an imposition route
// (#20415).
func incompleteStaticMPLSLSPMessage(lsp *MPLSLSPConfig) string {
	var missing []string
	if strings.TrimSpace(lsp.To) == "" {
		missing = append(missing, "to")
	}
	if len(lsp.OutLabels) == 0 {
		missing = append(missing, "label/out-labels")
	}
	if strings.TrimSpace(lsp.NextHop) == "" && strings.TrimSpace(lsp.Interface) == "" {
		missing = append(missing, "next-hop or interface")
	}
	if len(missing) == 0 {
		return ""
	}
	return fmt.Sprintf(
		"label-switched-path %s: missing required %s (signalled LSPs are not supported; static LSPs require destination, outgoing label, and next-hop or interface)",
		lsp.Name, strings.Join(missing, ", "),
	)
}

func validateStaticRouteLabels(scope string, routes []*StaticRoute, tolerant bool) ([]*StaticRoute, []string, error) {
	if len(routes) == 0 {
		return routes, nil, nil
	}
	var kept []*StaticRoute
	if tolerant {
		kept = make([]*StaticRoute, 0, len(routes))
	}
	var warnings []string
	for _, sr := range routes {
		if sr == nil {
			continue
		}
		var routeErr error
		if len(sr.invalidLabels) > 0 {
			routeErr = fmt.Errorf("%s route %s: invalid MPLS imposition label(s): %s", scope, sr.Destination, strings.Join(sr.invalidLabels, ", "))
		} else if len(sr.Labels) > MaxMPLSStackDepth {
			routeErr = fmt.Errorf("%s route %s: MPLS label stack depth %d exceeds maximum %d", scope, sr.Destination, len(sr.Labels), MaxMPLSStackDepth)
		}
		if routeErr != nil {
			if !tolerant {
				return routes, nil, routeErr
			}
			warnings = append(warnings, fmt.Sprintf("%v (downgraded to warning on tolerant path; static route %s quarantined)", routeErr, sr.Destination))
			continue
		}
		if tolerant {
			kept = append(kept, sr)
		}
	}
	if tolerant {
		return kept, warnings, nil
	}
	return routes, warnings, nil
}

func validateMPLSLabelRoute(lr *MPLSLabelRoute, knownVRFs map[string]struct{}) error {
	switch lr.Action {
	case "":
		return fmt.Errorf("label-route %d: must specify one of swap, php, pop, or vrf", lr.InLabel)
	case "swap", "php":
		// Ethernet MPLS switching paths require an IP next-hop so L2 destination
		// MAC resolution (static or dynamic ARP/NDP) has a neighbor lookup key (#19665).
		if len(lr.NextHops) == 0 {
			return fmt.Errorf("label-route %d (%s): must specify at least one next-hop IP address for Ethernet L2 neighbor resolution", lr.InLabel, lr.Action)
		}
		if len(lr.Weights) > 0 && len(lr.Weights) != len(lr.NextHops) {
			return fmt.Errorf("label-route %d: weight count (%d) must match next-hop count (%d)", lr.InLabel, len(lr.Weights), len(lr.NextHops))
		}
		if len(lr.EgressInterfaces) > 0 && len(lr.EgressInterfaces) != len(lr.NextHops) {
			return fmt.Errorf("label-route %d: interface count (%d) must match next-hop count (%d)", lr.InLabel, len(lr.EgressInterfaces), len(lr.NextHops))
		}
	case "vrf-pop":
		target := strings.TrimSpace(lr.Table)
		if target == "" {
			return fmt.Errorf("label-route %d (vrf-pop): must specify target routing-instance or table", lr.InLabel)
		}
		if target != "default" && target != "inet.0" && target != "inet6.0" {
			inst := strings.TrimSuffix(strings.TrimSuffix(target, ".inet.0"), ".inet6.0")
			if _, ok := knownVRFs[inst]; !ok {
				return fmt.Errorf("label-route %d: target routing-instance %q is not defined", lr.InLabel, inst)
			}
		}
	}
	return nil
}
