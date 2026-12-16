package userspace

import (
	"context"
	"fmt"
	"log/slog"
	"sort"
	"strings"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/routing"
	"github.com/vishvananda/netlink"
)

// kernelMPLSLinkInfo aliases routing.MPLSLinkInfo so snapshot import and the
// MPLS watcher share one canonical kernel-route decoder (#19851).
type kernelMPLSLinkInfo = routing.MPLSLinkInfo

// kernelMPLSRouteProvider is overridable in tests so pure snapshot builds never
// touch the host kernel's netlink socket.
var kernelMPLSRouteProvider = importKernelMPLSLabelRoutes

// cfgHasMPLSConfig reports whether MPLS is enabled anywhere in cfg (interfaces,
// protocols mpls / top-level mpls, or labelled static routes).
func cfgHasMPLSConfig(cfg *config.Config) bool {
	if cfg == nil {
		return false
	}
	if cfg.Protocols.MPLS != nil &&
		(len(cfg.Protocols.MPLS.Interfaces) > 0 ||
			len(cfg.Protocols.MPLS.LabelRoutes) > 0 ||
			len(cfg.Protocols.MPLS.LSPs) > 0) {
		return true
	}
	for _, iface := range cfg.Interfaces.Interfaces {
		if iface == nil || iface.Disable {
			continue
		}
		for _, unit := range iface.Units {
			if unit != nil && !unit.Disable && unit.FamilyMPLS {
				return true
			}
		}
	}
	if hasLabelledStaticRoutes(cfg.RoutingOptions.StaticRoutes) ||
		hasLabelledStaticRoutes(cfg.RoutingOptions.Inet6StaticRoutes) {
		return true
	}
	for _, ri := range cfg.RoutingInstances {
		if ri != nil && (hasLabelledStaticRoutes(ri.StaticRoutes) || hasLabelledStaticRoutes(ri.Inet6StaticRoutes)) {
			return true
		}
	}
	return false
}

func hasLabelledStaticRoutes(routes []*config.StaticRoute) bool {
	for _, sr := range routes {
		if sr != nil && len(sr.Labels) > 0 {
			return true
		}
	}
	return false
}

// buildMplsSnapshot compiles `cfg.Protocols.MPLS`, `family mpls` interfaces,
// labelled static routes, and (when MPLS is configured) live kernel AF_MPLS routes
// into a `MplsConfigSnapshot`. Returns nil when MPLS is unconfigured, keeping
// non-MPLS snapshots byte-identical and avoiding host netlink reads in unit tests.
func buildMplsSnapshot(cfg *config.Config) *MplsConfigSnapshot {
	if !cfgHasMPLSConfig(cfg) {
		return nil
	}
	var kernelRoutes []MplsLabelRouteSnapshot
	if kernelMPLSRouteProvider != nil {
		kernelRoutes = kernelMPLSRouteProvider(cfg)
	}
	return buildMplsSnapshotWithKernelRoutes(cfg, kernelRoutes)
}

func buildMplsSnapshotWithKernelRoutes(cfg *config.Config, kernelRoutes []MplsLabelRouteSnapshot) *MplsConfigSnapshot {
	if cfg == nil && len(kernelRoutes) == 0 {
		return nil
	}

	ifaceSet := make(map[string]struct{})
	labelByIn := make(map[uint32]MplsLabelRouteSnapshot)
	var impositions []MplsImpositionRouteSnapshot

	for _, kr := range kernelRoutes {
		if kr.InLabel >= config.MinMPLSLocalLabel && kr.InLabel <= config.MaxMPLSLabel {
			labelByIn[kr.InLabel] = kr
		}
	}

	if cfg != nil {
		collectConfiguredMPLSInterfaces(cfg, ifaceSet)
		collectConfiguredMPLSLabelRoutes(cfg, labelByIn)
		collectConfiguredMPLSLSPs(cfg, &impositions)
		collectConfiguredStaticImpositions(cfg, &impositions)
	}

	if len(ifaceSet) == 0 && len(labelByIn) == 0 && len(impositions) == 0 {
		return nil
	}
	return finalizeMplsConfigSnapshot(ifaceSet, labelByIn, impositions)
}

func collectConfiguredMPLSInterfaces(cfg *config.Config, ifaceSet map[string]struct{}) {
	for ifName, iface := range cfg.Interfaces.Interfaces {
		if iface == nil || iface.Disable {
			continue
		}
		for unitNum, unit := range iface.Units {
			if unit == nil || unit.Disable || !unit.FamilyMPLS {
				continue
			}
			ifaceSet[fmt.Sprintf("%s.%d", ifName, unitNum)] = struct{}{}
		}
	}
	if cfg.Protocols.MPLS != nil {
		for _, name := range cfg.Protocols.MPLS.Interfaces {
			if name != "" {
				ifaceSet[name] = struct{}{}
			}
		}
	}
}

func collectConfiguredMPLSLabelRoutes(cfg *config.Config, labelByIn map[uint32]MplsLabelRouteSnapshot) {
	if cfg.Protocols.MPLS == nil {
		return
	}
	for _, lr := range cfg.Protocols.MPLS.LabelRoutes {
		if lr == nil || lr.InLabel < config.MinMPLSLocalLabel || lr.InLabel > config.MaxMPLSLabel {
			continue
		}
		table, tableID := resolveMPLSTargetTable(lr.Table, lr.Payload)
		src := lr.Source
		if src == "" {
			src = "static"
		}
		var expClone *uint8
		if lr.ExpOverride != nil {
			v := *lr.ExpOverride
			expClone = &v
		}
		labelByIn[lr.InLabel] = MplsLabelRouteSnapshot{
			InLabel:          lr.InLabel,
			Action:           lr.Action,
			OutLabels:        append([]uint32(nil), lr.OutLabels...),
			NextHops:         append([]string(nil), lr.NextHops...),
			NextHopWeights:   append([]uint16(nil), lr.Weights...),
			EgressInterfaces: append([]string(nil), lr.EgressInterfaces...),
			Payload:          lr.Payload,
			Table:            table,
			TableID:          tableID,
			TTLMode:          lr.TTLMode,
			ExpOverride:      expClone,
			Source:           src,
		}
	}
}

func collectConfiguredMPLSLSPs(cfg *config.Config, out *[]MplsImpositionRouteSnapshot) {
	if cfg.Protocols.MPLS == nil {
		return
	}
	for _, lsp := range cfg.Protocols.MPLS.LSPs {
		if lsp == nil {
			continue
		}
		if strings.TrimSpace(lsp.To) == "" || len(lsp.OutLabels) == 0 ||
			(strings.TrimSpace(lsp.NextHop) == "" && strings.TrimSpace(lsp.Interface) == "") {
			slog.Warn("userspace: skipping incomplete static MPLS LSP (signalled LSPs are unsupported)",
				"lsp", lsp.Name,
				"to", lsp.To,
				"labels", len(lsp.OutLabels),
				"next_hop", lsp.NextHop,
				"interface", lsp.Interface)
			continue
		}
		table := "inet.0"
		if strings.Contains(lsp.To, ":") || strings.Contains(lsp.NextHop, ":") {
			table = "inet6.0"
		}
		*out = append(*out, MplsImpositionRouteSnapshot{
			Table:           table,
			Destination:     lsp.To,
			NextHop:         lsp.NextHop,
			EgressInterface: lsp.Interface,
			OutLabels:       append([]uint32(nil), lsp.OutLabels...),
			TTLMode:         lsp.TTLMode,
		})
	}
}

func collectConfiguredStaticImpositions(cfg *config.Config, out *[]MplsImpositionRouteSnapshot) {
	collectStaticRouteImpositions("inet.0", 0, cfg.RoutingOptions.StaticRoutes, out)
	collectStaticRouteImpositions("inet6.0", 0, cfg.RoutingOptions.Inet6StaticRoutes, out)
	for _, ri := range cfg.RoutingInstances {
		if ri == nil {
			continue
		}
		tid := uint32(config.StableRoutingInstanceTableID(ri.Name))
		collectStaticRouteImpositions(ri.Name+".inet.0", tid, ri.StaticRoutes, out)
		collectStaticRouteImpositions(ri.Name+".inet6.0", tid, ri.Inet6StaticRoutes, out)
	}
}

func collectStaticRouteImpositions(defaultTable string, tableID uint32, routes []*config.StaticRoute, out *[]MplsImpositionRouteSnapshot) {
	for _, sr := range routes {
		if sr == nil || len(sr.Labels) == 0 || sr.NoInstall || sr.Discard || sr.Reject {
			continue
		}
		table := defaultTable
		if strings.Contains(sr.Destination, ":") {
			if strings.HasSuffix(table, ".inet.0") {
				table = strings.TrimSuffix(table, ".inet.0") + ".inet6.0"
			} else if table == "inet.0" {
				table = "inet6.0"
			}
		}
		for _, nh := range sr.NextHops {
			if nh.Address == "" && nh.Interface == "" {
				continue
			}
			*out = append(*out, MplsImpositionRouteSnapshot{
				Table:           table,
				TableID:         tableID,
				Destination:     sr.Destination,
				NextHop:         nh.Address,
				EgressInterface: nh.Interface,
				OutLabels:       append([]uint32(nil), sr.Labels...),
				TTLMode:         "uniform",
			})
		}
	}
}

func finalizeMplsConfigSnapshot(
	ifaceSet map[string]struct{},
	labelByIn map[uint32]MplsLabelRouteSnapshot,
	impositions []MplsImpositionRouteSnapshot,
) *MplsConfigSnapshot {
	ifaces := make([]string, 0, len(ifaceSet))
	for name := range ifaceSet {
		ifaces = append(ifaces, name)
	}
	sort.Strings(ifaces)

	routes := make([]MplsLabelRouteSnapshot, 0, len(labelByIn))
	for _, r := range labelByIn {
		routes = append(routes, r)
	}
	sort.Slice(routes, func(i, j int) bool {
		return routes[i].InLabel < routes[j].InLabel
	})

	sort.Slice(impositions, func(i, j int) bool {
		if impositions[i].Table != impositions[j].Table {
			return impositions[i].Table < impositions[j].Table
		}
		if impositions[i].Destination != impositions[j].Destination {
			return impositions[i].Destination < impositions[j].Destination
		}
		if impositions[i].NextHop != impositions[j].NextHop {
			return impositions[i].NextHop < impositions[j].NextHop
		}
		return impositions[i].EgressInterface < impositions[j].EgressInterface
	})

	return &MplsConfigSnapshot{
		EnabledInterfaces: ifaces,
		LabelRoutes:       routes,
		ImpositionRoutes:  impositions,
	}
}

func resolveMPLSTargetTable(rawTable, payload string) (string, uint32) {
	t := strings.TrimSpace(rawTable)
	if t == "" {
		return "", 0
	}
	if t == "inet.0" || t == "inet6.0" || t == "default" {
		if strings.EqualFold(payload, "ipv6") && (t == "default" || t == "inet.0") {
			return "inet6.0", 0
		}
		if t == "default" {
			return "inet.0", 0
		}
		return t, 0
	}
	inst := t
	switch {
	case strings.HasSuffix(t, ".inet.0"):
		inst = strings.TrimSuffix(t, ".inet.0")
		if strings.EqualFold(payload, "ipv6") {
			t = inst + ".inet6.0"
		}
	case strings.HasSuffix(t, ".inet6.0"):
		inst = strings.TrimSuffix(t, ".inet6.0")
		if strings.EqualFold(payload, "ipv4") {
			t = inst + ".inet.0"
		}
	default:
		if strings.EqualFold(payload, "ipv6") {
			t = inst + ".inet6.0"
		} else {
			t = inst + ".inet.0"
		}
	}
	return t, uint32(config.StableRoutingInstanceTableID(inst))
}

// importKernelMPLSLabelRoutes reads AF_MPLS FIB entries from Linux netlink
// via the canonical routing.NetlinkMPLSRouteProvider decoder and adapts them
// through convertRoutingMPLSRoutes19810 (#19851). Gracefully returns nil when
// the kernel has no mpls_router module, no AF_MPLS routes, or on read error.
func importKernelMPLSLabelRoutes(cfg *config.Config) []MplsLabelRouteSnapshot {
	routes, err := importKernelMPLSLabelRoutesWithProvider(cfg, routing.NetlinkMPLSRouteProvider{})
	if err != nil {
		return nil
	}
	return routes
}

func importKernelMPLSLabelRoutesWithProvider(
	cfg *config.Config,
	provider routing.MPLSRouteProvider,
) ([]MplsLabelRouteSnapshot, error) {
	if provider == nil {
		return nil, nil
	}
	routes, err := provider.ListMPLSLabelRoutes(context.Background(), buildVRFTableIDMap(cfg))
	if err != nil {
		return nil, err
	}
	return convertRoutingMPLSRoutes19810(routes), nil
}

func buildVRFTableIDMap(cfg *config.Config) map[uint32]string {
	m := make(map[uint32]string)
	if cfg == nil {
		return m
	}
	for _, ri := range cfg.RoutingInstances {
		if ri == nil {
			continue
		}
		m[uint32(config.StableRoutingInstanceTableID(ri.Name))] = ri.Name
	}
	return m
}

func convertKernelMPLSRoute(
	r netlink.Route,
	vrfByTableID map[uint32]string,
	lookupLink func(int) (kernelMPLSLinkInfo, error),
) (MplsLabelRouteSnapshot, bool, error) {
	route, ok, err := routing.ConvertNetlinkMPLSRoute(r, vrfByTableID, lookupLink)
	if err != nil || !ok {
		return MplsLabelRouteSnapshot{}, false, err
	}
	wire := convertRoutingMPLSRoutes19810([]routing.MPLSLabelRoute{route})
	if len(wire) == 0 {
		return MplsLabelRouteSnapshot{}, false, nil
	}
	return wire[0], true, nil
}
