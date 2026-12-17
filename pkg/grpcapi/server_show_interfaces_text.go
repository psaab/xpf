// Phase 6 of #1043: extract the three netlink-driven interfaces
// ShowText case bodies (`interfaces-extensive`, `interfaces-detail`,
// `interfaces-statistics`) into dedicated methods. Same methodology as
// Phases 1-5 (#1148, #1150, #1151, #1153, #1154): semantic relocation,
// no behavior change. Each case body is moved verbatim apart from
// `&buf` references becoming `buf` (passed-in `*strings.Builder`).
//
// Unlike the earlier phases, these three case bodies have an early
// `netlink.LinkList()` error path that returns a gRPC status error, so
// the methods return `error` and the dispatcher rewraps via
// `if err := ...; err != nil { return nil, err }`. Error semantics are
// preserved verbatim from the original case bodies.

package grpcapi

import (
	"errors"
	"fmt"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"

	"github.com/psaab/xpf/pkg/cmdtree"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dataplane"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	dpformat "github.com/psaab/xpf/pkg/dataplane/userspace/format"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
	"github.com/psaab/xpf/pkg/lacpshow"
	"github.com/psaab/xpf/pkg/nicstats"
	"github.com/psaab/xpf/pkg/ra"
	"github.com/psaab/xpf/pkg/termsafe"
	"github.com/vishvananda/netlink"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

var (
	netlinkLinkListGRPC = netlink.LinkList
	netlinkAddrListGRPC = netlink.AddrList
	readNICStatsGRPC    = nicstats.Read
	readLinkSpeedGRPC   = readLinkSpeedSysfs
	readLinkDuplexGRPC  = readLinkDuplexSysfs
)

func readLinkSpeedSysfs(ifaceName string) int {
	data, err := os.ReadFile("/sys/class/net/" + ifaceName + "/speed")
	if err != nil {
		return 0
	}
	spd, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil || spd <= 0 {
		return 0
	}
	return spd
}

func readLinkDuplexSysfs(ifaceName string) string {
	data, err := os.ReadFile("/sys/class/net/" + ifaceName + "/duplex")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

// formatLinkSpeedGRPC matches pkg/cli/link.go formatSpeed (#10843, #20550):
// exact multiples of 1000 render as integer Gbps, non-integer gigabit speeds
// (e.g. 2500 Mbps) render one decimal truncated with integer math ("2.5Gbps"),
// and sub-gigabit speeds render in Mbps.
func formatLinkSpeedGRPC(mbps int) string {
	if mbps >= 1000 {
		if mbps%1000 == 0 {
			return fmt.Sprintf("%dGbps", mbps/1000)
		}
		return fmt.Sprintf("%d.%dGbps", mbps/1000, (mbps%1000)/100)
	}
	return fmt.Sprintf("%dMbps", mbps)
}

// formatLinkDuplexGRPC matches pkg/cli/link.go formatDuplex (#10843, #20550):
// missing or unrecognized sysfs duplex reports "Unknown" rather than
// fabricating "Full-duplex".
func formatLinkDuplexGRPC(duplex string) string {
	switch strings.ToLower(strings.TrimSpace(duplex)) {
	case "full":
		return "Full-duplex"
	case "half":
		return "Half-duplex"
	default:
		return "Unknown"
	}
}

// kernelToAuthoredMap builds a kernel-ifname -> authored-Junos-name reverse map
// from the active config, mirroring pkg/cli/cli_show_interfaces_shared.go so
// gRPC extensive/detail views resolve slash-authored interfaces identically to
// the local CLI (#4984, #20242).
func kernelToAuthoredMap(cfg *config.Config) map[string]string {
	m := make(map[string]string)
	if cfg == nil {
		return m
	}
	config.RangeInterfaces(cfg, func(_ string, ifc *config.InterfaceConfig) {
		m[config.LinuxIfName(ifc.Name)] = ifc.Name
	})
	return m
}

// authoredName resolves a kernel ifname to its authored Junos name via the
// reverse map, returning the kernel name unchanged for an unmanaged device.
func authoredName(kernelToAuthored map[string]string, kernelName string) string {
	if a, ok := kernelToAuthored[kernelName]; ok {
		return a
	}
	return kernelName
}

// ifaceFilterMatches reports whether an operator-supplied interface selector
// matches a kernel netdev by either its authored Junos name or kernel dash
// name (#4984, #20242).
func ifaceFilterMatches(filter, kernelName, authored string) bool {
	return filter == kernelName ||
		filter == authored ||
		config.LinuxIfName(filter) == kernelName
}

// showInterfacesExtensive renders `show interfaces [<name>] extensive` —
// admin/oper state, description, speed/duplex from sysfs, MTU, MAC, kernel and
// BPF traffic counters, and address list.
func (s *Server) showInterfacesExtensive(cfg *config.Config, filter string, buf *strings.Builder) error {
	linksList, err := netlinkLinkListGRPC()
	if err != nil {
		return status.Errorf(codes.Internal, "listing interfaces: %v", err)
	}
	sort.Slice(linksList, func(i, j int) bool {
		return linksList[i].Attrs().Name < linksList[j].Attrs().Name
	})
	// Build config lookup for description/speed/duplex/zone
	ifCfgMap := make(map[string]*config.InterfaceConfig)
	ifZoneMap := make(map[string]string)
	kernelToAuthored := kernelToAuthoredMap(cfg)
	quarantineClaimants := config.ZoneInterfaceQuarantineClaimantsForRows(cfg)
	// #4328: reth resolution — synthesize bondless reth aggregates (no kernel
	// netdev) and annotate physical members with their aenet aggregation.
	var rethMaps config.RethShowMaps
	if cfg != nil {
		rethMaps = cfg.RethShowMaps()
		// #5913: skip present-but-nil InterfaceConfig slots (tolerant load / HA
		// config-sync path admits them) via the shared nil-safe iterator — a raw
		// `range cfg.Interfaces.Interfaces` nil-derefs `ifc.Name` and panics the
		// in-process daemon on a routine `show interfaces extensive`.
		config.RangeInterfaces(cfg, func(_ string, ifc *config.InterfaceConfig) {
			ifCfgMap[ifc.Name] = ifc
		})
		for _, z := range cfg.Security.Zones {
			if z == nil { // #3493: tolerant/HA-sync path may carry a nil zone value
				continue
			}
			for _, ifName := range z.Interfaces {
				// #14364/#16562/#20242: a zone binds a LOGICAL member
				// ("ge-0/0/1.0", "eth0.0"); attribute unit-0/bare bindings
				// under their authored base name and query via dispName.
				if base, ok := config.PhysicalRowZoneKey(cfg, ifName); ok {
					ifZoneMap[base] = z.Name
				}
			}
		}
	}
	var aeStatus *dpuserspace.PktIOStatusWire
	if cfg != nil && len(cfg.AEBondSpecs()) > 0 {
		aeStatus = lacpshow.QueryPktIOStatus(s.dp)
	}
	renderedAE := make(map[string]bool)
	found := false
	for _, link := range linksList {
		attrs := link.Attrs()
		if attrs.Name == "lo" {
			continue
		}
		dispName := authoredName(kernelToAuthored, attrs.Name)
		if filter != "" && !ifaceFilterMatches(filter, attrs.Name, dispName) {
			continue
		}
		found = true
		adminUp := attrs.Flags&net.FlagUp != 0
		operUp := attrs.OperState == netlink.OperUp
		adminStr := "Disabled"
		if adminUp {
			adminStr = "Enabled"
		}
		linkStr := "Down"
		if operUp {
			linkStr = "Up"
		}
		fmt.Fprintf(buf, "Physical interface: %s, %s, Physical link is %s\n", dispName, adminStr, linkStr)
		if ifCfg, ok := ifCfgMap[dispName]; ok {
			if ifCfg.Description != "" {
				fmt.Fprintf(buf, "  Description: %s\n", ifCfg.Description)
			}
			if ifCfg.Speed != "" {
				fmt.Fprintf(buf, "  Speed: %s\n", ifCfg.Speed)
			}
			if ifCfg.Duplex != "" {
				fmt.Fprintf(buf, "  Duplex: %s\n", ifCfg.Duplex)
			}
		}
		if zone, ok := ifZoneMap[dispName]; ok {
			if claimants := quarantineClaimants[dispName]; claimants != nil {
				fmt.Fprintf(buf, "  Security zone: (none) %s\n",
					config.ZoneInterfaceQuarantineUnboundQualifierFor(claimants))
			} else {
				qualifier := ""
				if config.ZoneQuarantineExcludedReason(zone, cfg) != "" {
					qualifier = " " + config.ZoneQuarantineInterfacesQualifier
				}
				fmt.Fprintf(buf, "  Security zone: %s%s\n", zone, qualifier)
			}
		}
		// #4328: annotate a physical reth member with its aenet aggregation.
		if rethName, ok := rethMaps.LookupMember(dispName); ok && cfg != nil {
			fmt.Fprintf(buf, "  Redundant-ethernet: member of %s\n", rethName)
			for _, ru := range cfg.RethShowUnits(rethName) {
				fmt.Fprintf(buf, "  Logical interface %s.%d --> aenet %s.%d\n",
					dispName, ru.Unit, rethName, ru.Unit)
			}
		}
		if cfg != nil && lacpshow.RenderAEDetailForInterface(buf, cfg, aeStatus, dispName) {
			renderedAE[dispName] = true
			renderedAE[attrs.Name] = true
		}
		// Speed/duplex from sysfs (#10843, #20550)
		var linkExtras []string
		if spd := readLinkSpeedGRPC(attrs.Name); spd > 0 {
			linkExtras = append(linkExtras, "Speed: "+formatLinkSpeedGRPC(spd))
		}
		duplexStr := formatLinkDuplexGRPC(readLinkDuplexGRPC(attrs.Name))
		linkExtras = append(linkExtras, "Link-mode: "+duplexStr)
		fmt.Fprintf(buf, "  Link-level type: %s, MTU: %d, %s\n", attrs.EncapType, attrs.MTU, strings.Join(linkExtras, ", "))
		if len(attrs.HardwareAddr) > 0 {
			fmt.Fprintf(buf, "  Current address: %s\n", attrs.HardwareAddr)
		}
		fmt.Fprintf(buf, "  Interface index: %d\n", attrs.Index)
		if st := attrs.Statistics; st != nil {
			fmt.Fprintf(buf, "  Traffic statistics:\n")
			fmt.Fprintf(buf, "    Input:  %d bytes, %d packets\n", st.RxBytes, st.RxPackets)
			fmt.Fprintf(buf, "    Output: %d bytes, %d packets\n", st.TxBytes, st.TxPackets)
			fmt.Fprintf(buf, "  Input errors:\n")
			fmt.Fprintf(buf, "    Errors: %d, Drops: %d, Overruns: %d, Frame: %d\n",
				st.RxErrors, st.RxDropped, st.RxOverErrors, st.RxFrameErrors)
			fmt.Fprintf(buf, "  Output errors:\n")
			fmt.Fprintf(buf, "    Errors: %d, Drops: %d, Carrier: %d, Collisions: %d\n",
				st.TxErrors, st.TxDropped, st.TxCarrierErrors, st.Collisions)
		}
		// BPF traffic counters (XDP/TC level) (#10112, #10843, #20550)
		if s.dp != nil && s.dp.IsLoaded() {
			if ctrs, err := s.dp.ReadInterfaceCounters(attrs.Index); err != nil {
				if !errors.Is(err, dataplane.ErrInterfaceCountersNotApplicable) {
					fmt.Fprintf(buf, "  warning: BPF interface counter read failed for %s: %v\n", dispName, err)
				}
			} else {
				fmt.Fprintf(buf, "  BPF statistics:\n")
				fmt.Fprintf(buf, "    Input:  %d packets, %d bytes\n", ctrs.RxPackets, ctrs.RxBytes)
				fmt.Fprintf(buf, "    Output: %d packets, %d bytes\n", ctrs.TxPackets, ctrs.TxBytes)
			}
		}
		// Hardware NIC driver drop counters (ETHTOOL_GSTATS / ethtool -S, #19588)
		writeExtensiveHWDrops(buf, readNICStatsGRPC(attrs.Name))
		addrs, err := netlinkAddrListGRPC(link, netlink.FAMILY_ALL)
		if err != nil {
			fmt.Fprintf(buf, "  Addresses unavailable: %v\n", err)
		} else {
			for _, a := range addrs {
				fmt.Fprintf(buf, "  Address: %s\n", a.IPNet)
			}
		}
		fmt.Fprintln(buf)
	}

	// #4328: bondless reth aggregates have no kernel netdev — append them.
	if cfg != nil {
		if writeRethDetail(buf, cfg, rethMaps, filter, found) {
			found = true
		}
		if lacpshow.RenderSyntheticAEDetailBlocks(buf, cfg, aeStatus, filter, renderedAE) {
			found = true
		}
	}
	if filter != "" && !found {
		fmt.Fprintf(buf, "Interface %s not found\n", termsafe.SanitizeForDisplay(filter))
	}
	return nil
}

// showInterfacesDetail renders the Junos-style detail view, optionally
// filtered to a single interface name (`filter`).
func (s *Server) showInterfacesDetail(cfg *config.Config, filter string, buf *strings.Builder) error {
	linksList, err := netlinkLinkListGRPC()
	if err != nil {
		return status.Errorf(codes.Internal, "listing interfaces: %v", err)
	}
	sort.Slice(linksList, func(i, j int) bool {
		return linksList[i].Attrs().Name < linksList[j].Attrs().Name
	})
	ifZoneMap := make(map[string]string)
	ifDescMap := make(map[string]string)
	kernelToAuthored := kernelToAuthoredMap(cfg)
	quarantineClaimants := config.ZoneInterfaceQuarantineClaimantsForRows(cfg)
	// #4328: reth resolution — a bondless reth has no kernel netdev, so the
	// netlink walk never emits it. Build the shared maps to synthesize the
	// aggregate from config and annotate physical members with their aenet
	// aggregation.
	var rethMaps config.RethShowMaps
	if cfg != nil {
		rethMaps = cfg.RethShowMaps()
		for _, z := range cfg.Security.Zones {
			if z == nil { // #3493: tolerant/HA-sync path may carry a nil zone value
				continue
			}
			for _, ifName := range z.Interfaces {
				// #14364/#16562/#20242: see showInterfacesExtensive — only a
				// unit-0 (or bare) binding is attributed to the physical
				// row via the shared config.PhysicalRowZoneKey.
				if base, ok := config.PhysicalRowZoneKey(cfg, ifName); ok {
					ifZoneMap[base] = z.Name
				}
			}
		}
		// #5913: skip present-but-nil InterfaceConfig slots via the shared
		// nil-safe iterator (tolerant load / HA config-sync path) — a raw
		// `range cfg.Interfaces.Interfaces` nil-derefs `ifc.Description` and
		// panics on a routine `show interfaces detail`.
		config.RangeInterfaces(cfg, func(_ string, ifc *config.InterfaceConfig) {
			if ifc.Description != "" {
				ifDescMap[ifc.Name] = ifc.Description
			}
		})
	}
	var aeStatus *dpuserspace.PktIOStatusWire
	if cfg != nil && len(cfg.AEBondSpecs()) > 0 {
		aeStatus = lacpshow.QueryPktIOStatus(s.dp)
	}
	renderedAE := make(map[string]bool)
	found := false
	for _, link := range linksList {
		attrs := link.Attrs()
		if attrs.Name == "lo" {
			continue
		}
		dispName := authoredName(kernelToAuthored, attrs.Name)
		if filter != "" && !ifaceFilterMatches(filter, attrs.Name, dispName) {
			continue
		}
		found = true
		adminUp := attrs.Flags&net.FlagUp != 0
		operUp := attrs.OperState == netlink.OperUp
		adminStr := "Disabled"
		if adminUp {
			adminStr = "Enabled"
		}
		linkStr := "Down"
		if operUp {
			linkStr = "Up"
		}
		fmt.Fprintf(buf, "Physical interface: %s, %s, Physical link is %s\n", dispName, adminStr, linkStr)
		if desc, ok := ifDescMap[dispName]; ok {
			fmt.Fprintf(buf, "  Description: %s\n", desc)
		}
		fmt.Fprintf(buf, "  Interface index: %d, SNMP ifIndex: %d\n", attrs.Index, attrs.Index)
		// Speed/duplex from sysfs
		linkType := attrs.EncapType
		if linkType == "" {
			linkType = "Ethernet"
		}
		speedStr := ""
		if spd := readLinkSpeedGRPC(attrs.Name); spd > 0 {
			speedStr = ", Speed: " + formatLinkSpeedGRPC(spd)
		}
		duplexStr := ""
		switch strings.ToLower(readLinkDuplexGRPC(attrs.Name)) {
		case "full":
			duplexStr = ", Duplex: Full-duplex"
		case "half":
			duplexStr = ", Duplex: Half-duplex"
		}
		fmt.Fprintf(buf, "  Link-level type: %s, MTU: %d%s%s\n", linkType, attrs.MTU, speedStr, duplexStr)
		if len(attrs.HardwareAddr) > 0 {
			fmt.Fprintf(buf, "  Current address: %s\n", attrs.HardwareAddr)
		}
		if zone, ok := ifZoneMap[dispName]; ok {
			if claimants := quarantineClaimants[dispName]; claimants != nil {
				fmt.Fprintf(buf, "  Security zone: (none) %s\n",
					config.ZoneInterfaceQuarantineUnboundQualifierFor(claimants))
			} else {
				qualifier := ""
				if config.ZoneQuarantineExcludedReason(zone, cfg) != "" {
					qualifier = " " + config.ZoneQuarantineInterfacesQualifier
				}
				fmt.Fprintf(buf, "  Security zone: %s%s\n", zone, qualifier)
			}
		}
		if cfg != nil && lacpshow.RenderAEDetailForInterface(buf, cfg, aeStatus, dispName) {
			renderedAE[dispName] = true
			renderedAE[attrs.Name] = true
		}
		fmt.Fprintf(buf, "  Logical interface %s.0\n", dispName)
		// #4328: annotate a physical reth member with its aenet aggregation.
		if rethName, ok := rethMaps.LookupMember(dispName); ok && cfg != nil {
			fmt.Fprintf(buf, "    Redundant-ethernet: member of %s\n", rethName)
			for _, ru := range cfg.RethShowUnits(rethName) {
				fmt.Fprintf(buf, "    Logical interface %s.%d --> aenet %s.%d\n",
					dispName, ru.Unit, rethName, ru.Unit)
			}
		}
		addrs, err := netlinkAddrListGRPC(link, netlink.FAMILY_ALL)
		if err != nil {
			fmt.Fprintf(buf, "    Addresses unavailable: %v\n", err)
		} else if len(addrs) > 0 {
			fmt.Fprintf(buf, "    Addresses:\n")
			for _, a := range addrs {
				fmt.Fprintf(buf, "      %s\n", a.IPNet)
			}
		}
		if st := attrs.Statistics; st != nil {
			fmt.Fprintf(buf, "  Traffic statistics:\n")
			fmt.Fprintf(buf, "    Input  packets:             %12d\n", st.RxPackets)
			fmt.Fprintf(buf, "    Output packets:             %12d\n", st.TxPackets)
			fmt.Fprintf(buf, "    Input  bytes:               %12d\n", st.RxBytes)
			fmt.Fprintf(buf, "    Output bytes:               %12d\n", st.TxBytes)
			fmt.Fprintf(buf, "    Input  errors:              %12d\n", st.RxErrors)
			fmt.Fprintf(buf, "    Output errors:              %12d\n", st.TxErrors)
		}
		fmt.Fprintln(buf)
	}

	// #4328: bondless reth aggregates + absent-device members.
	if cfg != nil {
		if writeRethDetail(buf, cfg, rethMaps, filter, found) {
			found = true
		}
		if lacpshow.RenderSyntheticAEDetailBlocks(buf, cfg, aeStatus, filter, renderedAE) {
			found = true
		}
	}
	if filter != "" && !found {
		fmt.Fprintf(buf, "Interface %s not found\n", termsafe.SanitizeForDisplay(filter))
	}
	return nil
}

// showInterfacesStatistics renders `show interfaces [<name>] statistics`
// (input/output packets/bytes/errors), excluding lo, VRFs, XFRM, and GRE
// devices, resolving kernel dash-named netdevs to authored names (#20242).
// filter is honoured for the #9065 reason recorded on showInterfacesExtensive.
func (s *Server) showInterfacesStatistics(cfg *config.Config, filter string, buf *strings.Builder) error {
	linksList, err := netlinkLinkListGRPC()
	if err != nil {
		return status.Errorf(codes.Internal, "listing interfaces: %v", err)
	}
	sort.Slice(linksList, func(i, j int) bool {
		return linksList[i].Attrs().Name < linksList[j].Attrs().Name
	})
	kernelToAuthored := kernelToAuthoredMap(cfg)
	fmt.Fprintf(buf, "%-16s %15s %15s %15s %15s %10s %10s\n",
		"Interface", "Input packets", "Input bytes", "Output packets", "Output bytes", "In errors", "Out errors")
	for _, link := range linksList {
		name := link.Attrs().Name
		if name == "lo" || strings.HasPrefix(name, "vrf-") ||
			strings.HasPrefix(name, "xfrm") || strings.HasPrefix(name, "gre-") {
			continue
		}
		dispName := authoredName(kernelToAuthored, name)
		if filter != "" && !ifaceFilterMatches(filter, name, dispName) {
			continue
		}
		st := link.Attrs().Statistics
		if st == nil {
			continue
		}
		fmt.Fprintf(buf, "%-16s %15d %15d %15d %15d %10d %10d\n",
			dispName, st.RxPackets, st.RxBytes, st.TxPackets, st.TxBytes,
			st.RxErrors, st.TxErrors)
	}
	return nil
}

// --- #1700: residual ShowText branches ---

func (s *Server) showClassOfService(req *pb.ShowTextRequest, cfg *config.Config, buf *strings.Builder) (*pb.ShowTextResponse, error) {
	selector := ""
	if strings.HasPrefix(req.Topic, "class-of-service:") {
		selector = strings.TrimPrefix(req.Topic, "class-of-service:")
	}
	var status *dpuserspace.ProcessStatus
	if userspaceStatus, err := s.userspaceDataplaneStatus(); err == nil {
		status = &userspaceStatus
	}
	buf.WriteString(dpformat.FormatCoSInterfaceSummary(cfg, status, selector))
	return &pb.ShowTextResponse{Output: buf.String()}, nil
}

// showInterfacesQueue renders `show interfaces queue [<interface>]` (#4228
// Gap 7) from the live userspace CoS runtime snapshot. Topic form is
// "interfaces-queue" or "interfaces-queue:<selector>".
func (s *Server) showInterfacesQueue(req *pb.ShowTextRequest, buf *strings.Builder) (*pb.ShowTextResponse, error) {
	selector := strings.TrimPrefix(req.Topic, "interfaces-queue")
	selector = strings.TrimPrefix(selector, ":")
	if selector == "" {
		selector = req.Filter
	}
	var status *dpuserspace.ProcessStatus
	userspaceStatus, statusErr := s.userspaceDataplaneStatus()
	if statusErr == nil {
		status = &userspaceStatus
	}
	// Surface a status-retrieval error instead of conflating it with an empty
	// CoS snapshot (#5326) — the remote CLI must see "unreachable", not "no
	// queues active", during the uncertain window.
	buf.WriteString(dpformat.FormatInterfacesQueue(status, statusErr, selector))
	return &pb.ShowTextResponse{Output: buf.String()}, nil
}

// showCoSClassifier renders `show class-of-service classifier [name <n>]
// [type <dscp|ieee-802.1>]` (#4228 Gap 7). Topic form is "cos-classifier" or
// "cos-classifier:name=<n>,type=<t>".
func (s *Server) showCoSClassifier(req *pb.ShowTextRequest, cfg *config.Config, buf *strings.Builder) (*pb.ShowTextResponse, error) {
	nameFilter, typeFilter := parseCoSTopicNameType(req.Topic, "cos-classifier")
	buf.WriteString(dpformat.FormatCoSClassifiers(cfg, nameFilter, typeFilter))
	return &pb.ShowTextResponse{Output: buf.String()}, nil
}

// showCoSRewriteRule renders `show class-of-service rewrite-rule [name <n>]
// [type <dscp|ieee-802.1|inet-precedence|exp>]` (#6848). Topic form is
// "cos-rewrite-rule" or "cos-rewrite-rule:name=<n>,type=<t>" — the same
// encoding showCoSClassifier uses, so the two siblings share
// parseCoSTopicNameType.
func (s *Server) showCoSRewriteRule(req *pb.ShowTextRequest, cfg *config.Config, buf *strings.Builder) (*pb.ShowTextResponse, error) {
	nameFilter, typeFilter := parseCoSTopicNameType(req.Topic, "cos-rewrite-rule")
	buf.WriteString(dpformat.FormatCoSRewriteRules(cfg, nameFilter, typeFilter))
	return &pb.ShowTextResponse{Output: buf.String()}, nil
}

// parseCoSTopicNameType extracts the `name=` / `type=` params from a
// "<prefix>[:k=v,k=v]" ShowText topic, shared by the CoS classifier and
// rewrite-rule handlers (#6848).
//
// #6858: the decode is cmdtree's, and it is the exact inverse of the encode the
// remote `cli` binary runs (cmdtree.CoSNameTypeTopic). Keeping the two halves
// of one wire format in one package is what lets a filter value containing the
// separator — `rewrite-rules dscp "rw,x"` commits — round-trip instead of
// truncating at the comma and rendering a different rule.
func parseCoSTopicNameType(topic, prefix string) (nameFilter, typeFilter string) {
	return cmdtree.ParseCoSNameTypeTopic(topic, prefix)
}

// showCoSSchedulerMap renders `show class-of-service scheduler-map [<name>]`
// (#4228 Gap 7). Topic form is "cos-scheduler-map" or "cos-scheduler-map:<name>".
func (s *Server) showCoSSchedulerMap(req *pb.ShowTextRequest, cfg *config.Config, buf *strings.Builder) (*pb.ShowTextResponse, error) {
	name := strings.TrimPrefix(req.Topic, "cos-scheduler-map")
	name = strings.TrimPrefix(name, ":")
	buf.WriteString(dpformat.FormatCoSSchedulerMaps(cfg, name))
	return &pb.ShowTextResponse{Output: buf.String()}, nil
}

// showCoSForwardingClass renders `show class-of-service forwarding-class`
// (#4228 Gap 7) — the forwarding-class to queue table.
func (s *Server) showCoSForwardingClass(cfg *config.Config, buf *strings.Builder) (*pb.ShowTextResponse, error) {
	buf.WriteString(dpformat.FormatCoSForwardingClasses(cfg))
	return &pb.ShowTextResponse{Output: buf.String()}, nil
}

func (s *Server) showVLANs(cfg *config.Config, buf *strings.Builder) {
	if cfg == nil || len(cfg.Interfaces.Interfaces) == 0 {
		buf.WriteString("No VLANs configured\n")
	} else {
		// #14364 (the gRPC twin of the #5325 CLI fix): a zone binds a
		// LOGICAL member such as "ge-0/0/9.50", but the entry loop below
		// keys rows by BASE name + unit number. Keying by the raw member
		// and querying with the bare base name missed every
		// unit-qualified binding. Build the SAME canonical "base.unit"
		// keys the query uses, plus a base-only map for unqualified
		// bindings (which govern every unit).
		ifZone := make(map[string]string)     // "base.unit" -> zone
		ifZoneBase := make(map[string]string) // "base" -> zone (all units)
		for zoneName, zone := range cfg.Security.Zones {
			if zone == nil { // #3493: tolerant/HA-sync path may carry a nil zone value
				continue
			}
			for _, iface := range zone.Interfaces {
				s := cfg.SplitInterfaceUnitRef(iface)
				if s.HasUnit {
					if u, _, err := config.CanonicalLogicalUnit(s.UnitTok); err == nil {
						ifZone[fmt.Sprintf("%s.%d", s.Base, u)] = zoneName
						continue
					}
				}
				ifZoneBase[s.Base] = zoneName
			}
		}
		type vlanEntry struct {
			iface  string
			unit   int
			vlanID int
			zone   string
			trunk  bool
		}
		var entries []vlanEntry
		// #5910: the tolerant load / HA config-sync path admits present-but-nil
		// InterfaceConfig / InterfaceUnit map values (#3494/#5068). Walk via the
		// shared nil-safe iterators so a nil slot is skipped, not dereferenced —
		// a raw `range ifc.Units` / `unit.VlanID` nil-derefs and panics the
		// in-process daemon during a routine `show vlans`.
		config.RangeInterfaces(cfg, func(_ string, ifc *config.InterfaceConfig) {
			config.RangeUnits(ifc, func(unitNum int, unit *config.InterfaceUnit) {
				if unit.VlanID > 0 || ifc.TaggingEnabled() {
					// #14364: query with the SAME canonical "base.unit"
					// key used when building ifZone; fall back to a
					// base-only binding (which governs every unit).
					zone := ifZone[fmt.Sprintf("%s.%d", ifc.Name, unitNum)]
					if zone == "" {
						zone = ifZoneBase[ifc.Name]
					}
					entries = append(entries, vlanEntry{
						iface:  ifc.Name,
						unit:   unitNum,
						vlanID: unit.VlanID,
						zone:   zone,
						trunk:  ifc.TaggingEnabled(),
					})
				}
			})
		})
		if len(entries) == 0 {
			buf.WriteString("No VLANs configured\n")
		} else {
			sort.Slice(entries, func(i, j int) bool {
				if entries[i].iface != entries[j].iface {
					return entries[i].iface < entries[j].iface
				}
				return entries[i].unit < entries[j].unit
			})
			fmt.Fprintf(buf, "%-16s %-6s %-8s %-12s %s\n", "Interface", "Unit", "VLAN ID", "Zone", "Mode")
			for _, e := range entries {
				mode := "access"
				if e.trunk {
					mode = "trunk"
				}
				vid := fmt.Sprintf("%d", e.vlanID)
				if e.vlanID == 0 {
					vid = "native"
				}
				zoneLabel := e.zone
				qualifier := ""
				rowKey := fmt.Sprintf("%s.%d", e.iface, e.unit)
				if claimants := config.ZoneInterfaceQuarantineClaimantsForRows(cfg)[rowKey]; claimants != nil {
					zoneLabel = "(none)"
					qualifier = " " + config.ZoneInterfaceQuarantineUnboundQualifierFor(claimants)
				} else if config.ZoneQuarantineExcludedReason(e.zone, cfg) != "" {
					qualifier = " " + config.ZoneQuarantineInterfacesQualifier
				}
				fmt.Fprintf(buf, "%-16s %-6d %-8s %-12s%s %s\n", e.iface, e.unit, vid, zoneLabel, qualifier, mode)
			}
		}
	}
}

func (s *Server) showIPv6RouterAdvertisement(cfg *config.Config, buf *strings.Builder) {
	if s.raMgr == nil {
		fmt.Fprintln(buf, "Router Advertisements: not available")
		return
	}
	ra.FormatSenderStatus(buf, s.raMgr.Status())
}
