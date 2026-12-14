package userspace

import (
	"fmt"
	"sort"
	"strings"

	"github.com/psaab/xpf/pkg/config"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// kernelMPLSLinkInfo summarizes a Linux netlink link index for AF_MPLS route import.
type kernelMPLSLinkInfo struct {
	Name  string
	IsVRF bool
	Table uint32
}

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
		if lsp == nil || len(lsp.OutLabels) == 0 || (lsp.NextHop == "" && lsp.Interface == "") {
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
// (e.g. programmed by FRR ldpd/bgpd). Gracefully returns nil when the kernel
// has no mpls_router module or no AF_MPLS routes.
func importKernelMPLSLabelRoutes(cfg *config.Config) []MplsLabelRouteSnapshot {
	routes, err := netlink.RouteListFiltered(unix.AF_MPLS, &netlink.Route{}, 0)
	if err != nil || len(routes) == 0 {
		return nil
	}
	vrfByTableID := buildVRFTableIDMap(cfg)
	linkCache := make(map[int]kernelMPLSLinkInfo)
	lookupLink := func(idx int) kernelMPLSLinkInfo {
		if idx <= 0 {
			return kernelMPLSLinkInfo{}
		}
		if cached, ok := linkCache[idx]; ok {
			return cached
		}
		var info kernelMPLSLinkInfo
		if lnk, lerr := netlink.LinkByIndex(idx); lerr == nil && lnk != nil {
			info.Name = lnk.Attrs().Name
			if vrf, ok := lnk.(*netlink.Vrf); ok {
				info.IsVRF = true
				info.Table = vrf.Table
			}
		}
		linkCache[idx] = info
		return info
	}
	var out []MplsLabelRouteSnapshot
	for _, r := range routes {
		if entry, ok := convertKernelMPLSRoute(r, vrfByTableID, lookupLink); ok {
			out = append(out, entry)
		}
	}
	return out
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
	lookupLink func(int) kernelMPLSLinkInfo,
) (MplsLabelRouteSnapshot, bool) {
	if r.MPLSDst == nil {
		return MplsLabelRouteSnapshot{}, false
	}
	if r.Type != 0 && r.Type != unix.RTN_UNICAST {
		return MplsLabelRouteSnapshot{}, false
	}
	inLabel := uint32(*r.MPLSDst)
	if inLabel < config.MinMPLSLocalLabel || inLabel > config.MaxMPLSLabel {
		return MplsLabelRouteSnapshot{}, false
	}

	entry := MplsLabelRouteSnapshot{
		InLabel: inLabel,
		Source:  kernelMPLSProtocolSource(r.Protocol),
	}

	if len(r.MultiPath) > 0 {
		if !populateKernelMPLSMultiPath(&entry, r.MultiPath, lookupLink) {
			return MplsLabelRouteSnapshot{}, false
		}
		return entry, true
	}

	outLabels, isImplicitNull, validDst := extractKernelNewDstLabels(r.NewDst)
	if !validDst {
		return MplsLabelRouteSnapshot{}, false
	}
	linkInfo := lookupLink(r.LinkIndex)
	nhStr := extractKernelNextHopAddr(r.Gw, r.Via)

	if nhStr != "" {
		entry.NextHops = append(entry.NextHops, nhStr)
	}
	if linkInfo.Name != "" && !linkInfo.IsVRF {
		entry.EgressInterfaces = append(entry.EgressInterfaces, linkInfo.Name)
	}

	switch {
	case len(outLabels) > 0:
		entry.Action = "swap"
		entry.OutLabels = outLabels
	case isImplicitNull || nhStr != "" || (linkInfo.Name != "" && !linkInfo.IsVRF):
		entry.Action = "php"
	case linkInfo.IsVRF:
		vrfName := strings.TrimPrefix(linkInfo.Name, "vrf-")
		if known, ok := vrfByTableID[linkInfo.Table]; ok {
			vrfName = known
		}
		entry.Action = "vrf-pop"
		entry.Table, entry.TableID = resolveMPLSTargetTable(vrfName, "")
	case r.Table > 0 && r.Table != unix.RT_TABLE_MAIN:
		if known, ok := vrfByTableID[uint32(r.Table)]; ok {
			entry.Action = "vrf-pop"
			entry.Table, entry.TableID = resolveMPLSTargetTable(known, "")
		} else {
			// Unknown non-main kernel VRF table: refuse to leak into global inet.0.
			return MplsLabelRouteSnapshot{}, false
		}
	default:
		entry.Action = "pop"
	}
	return entry, true
}

func populateKernelMPLSMultiPath(
	entry *MplsLabelRouteSnapshot,
	mps []*netlink.NexthopInfo,
	lookupLink func(int) kernelMPLSLinkInfo,
) bool {
	anySwap := false
	anyEgressIface := false
	for _, mp := range mps {
		if mp == nil {
			continue
		}
		if mp.Flags&(unix.RTNH_F_DEAD|unix.RTNH_F_LINKDOWN) != 0 {
			continue
		}
		labels, isImpNull, validDst := extractKernelNewDstLabels(mp.NewDst)
		if !validDst {
			continue
		}
		nhStr := extractKernelNextHopAddr(mp.Gw, mp.Via)
		linkInfo := lookupLink(mp.LinkIndex)
		if linkInfo.IsVRF {
			continue
		}
		if nhStr == "" && linkInfo.Name == "" {
			continue
		}
		entry.NextHops = append(entry.NextHops, nhStr)
		// Always append (including "" placeholder on LinkByIndex miss) so
		// EgressInterfaces[i] remains index-aligned with NextHops[i].
		entry.EgressInterfaces = append(entry.EgressInterfaces, linkInfo.Name)
		if linkInfo.Name != "" {
			anyEgressIface = true
		}
		entry.NextHopWeights = append(entry.NextHopWeights, clampKernelMPWeight(mp.Hops))

		if len(labels) > 0 {
			anySwap = true
			entry.PathOutLabels = append(entry.PathOutLabels, labels)
			if len(entry.OutLabels) == 0 {
				entry.OutLabels = append([]uint32(nil), labels...)
			}
		} else if isImpNull {
			entry.PathOutLabels = append(entry.PathOutLabels, []uint32{3})
		} else {
			// Emit a non-nil empty inner slice so JSON encodes `[]` rather than
			// `null` when combined with a labeled swap path (#19664).
			entry.PathOutLabels = append(entry.PathOutLabels, []uint32{})
		}
	}
	if len(entry.NextHops) == 0 {
		return false
	}
	if !anyEgressIface {
		entry.EgressInterfaces = nil
	}
	if anySwap {
		entry.Action = "swap"
	} else {
		entry.Action = "php"
		entry.PathOutLabels = nil
	}
	return true
}

func extractKernelNewDstLabels(dst netlink.Destination) ([]uint32, bool, bool) {
	if dst == nil {
		return nil, false, true
	}
	mplsDst, ok := dst.(*netlink.MPLSDestination)
	if !ok || mplsDst == nil || len(mplsDst.Labels) == 0 {
		return nil, false, false
	}
	if len(mplsDst.Labels) == 1 && mplsDst.Labels[0] == 3 {
		return nil, true, true
	}
	if len(mplsDst.Labels) > 12 {
		return nil, false, false
	}
	out := make([]uint32, 0, len(mplsDst.Labels))
	for _, l := range mplsDst.Labels {
		if l == 0 || l == 2 || (l >= config.MinMPLSLocalLabel && l <= config.MaxMPLSLabel) {
			out = append(out, uint32(l))
			continue
		}
		return nil, false, false
	}
	return out, false, true
}

func extractKernelNextHopAddr(gw interface{ String() string }, via netlink.Destination) string {
	if gw != nil {
		if s := gw.String(); s != "" && s != "<nil>" {
			return s
		}
	}
	if via != nil {
		if v, ok := via.(*netlink.Via); ok && v.Addr != nil {
			return v.Addr.String()
		}
	}
	return ""
}

func clampKernelMPWeight(hops int) uint16 {
	w := hops + 1
	if w < 1 {
		return 1
	}
	if w > 65535 {
		return 65535
	}
	return uint16(w)
}

func kernelMPLSProtocolSource(proto netlink.RouteProtocol) string {
	switch int(proto) {
	case unix.RTPROT_STATIC:
		return "kernel-static"
	case unix.RTPROT_BGP:
		return "bgp"
	case 187: // FRR RTPROT_ISIS
		return "isis"
	case 188: // FRR RTPROT_OSPF
		return "ospf"
	case 197: // FRR RTPROT_SRTE
		return "sr-mpls"
	case unix.RTPROT_ZEBRA, 196:
		return "ldp"
	default:
		return "kernel"
	}
}
