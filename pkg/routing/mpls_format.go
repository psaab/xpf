package routing

import (
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/termsafe"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

var mplsInterfaceLinkByNameFn = netlink.LinkByName

// MPLSLabelRow is one LFIB entry rendered by `show mpls label-table` and
// `show route table mpls.0`.
type MPLSLabelRow struct {
	InLabel   uint32
	Action    string
	OutLabels []uint32
	NextHops  []string
	Payload   string
	Table     string
	TTLMode   string
	Source    string
	Packets   uint64
	Bytes     uint64
}

// MPLSCountersSummary holds aggregate MPLS dataplane counters for CLI display.
type MPLSCountersSummary struct {
	SwitchedPackets   uint64
	SwitchedBytes     uint64
	ImposedPackets    uint64
	ImposedBytes      uint64
	DisposedV4Packets uint64
	DisposedV6Packets uint64
	DisposedBytes     uint64
	DropsTotal        uint64
}

// CollectMPLSLabelRows merges configured static label routes with optional live
// dataplane rows (live rows supply packet/byte counters and kernel-learned labels).
func CollectMPLSLabelRows(cfg *config.Config, live []MPLSLabelRow) []MPLSLabelRow {
	byLabel := make(map[uint32]MPLSLabelRow)
	if cfg != nil && cfg.Protocols.MPLS != nil {
		for _, lr := range cfg.Protocols.MPLS.LabelRoutes {
			if lr == nil {
				continue
			}
			src := lr.Source
			if src == "" {
				src = "static"
			}
			byLabel[lr.InLabel] = MPLSLabelRow{
				InLabel:   lr.InLabel,
				Action:    lr.Action,
				OutLabels: append([]uint32(nil), lr.OutLabels...),
				NextHops:  append([]string(nil), lr.NextHops...),
				Payload:   lr.Payload,
				Table:     lr.Table,
				TTLMode:   lr.TTLMode,
				Source:    src,
			}
		}
	}
	for _, row := range live {
		byLabel[row.InLabel] = row
	}
	out := make([]MPLSLabelRow, 0, len(byLabel))
	for _, r := range byLabel {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].InLabel < out[j].InLabel
	})
	return out
}

// FormatMPLSLabelTable renders `mpls.0` / `show mpls label-table`.
// All operator/kernel string fields are sanitized via termsafe.SanitizeForDisplay.
func FormatMPLSLabelTable(rows []MPLSLabelRow, summary *MPLSCountersSummary) string {
	var b strings.Builder
	fmt.Fprintf(&b, "mpls.0: %d label routes\n", len(rows))
	if len(rows) == 0 {
		b.WriteString("  (no MPLS label routes installed)\n")
	} else {
		fmt.Fprintf(&b, "  %-10s %-10s %-18s %-20s %-16s %-10s %10s %12s\n",
			"In-Label", "Action", "Out-Labels", "Next-Hop", "Table/VRF", "Source", "Packets", "Bytes")
		for _, r := range rows {
			outStr := "-"
			if len(r.OutLabels) > 0 {
				parts := make([]string, len(r.OutLabels))
				for i, l := range r.OutLabels {
					parts[i] = fmt.Sprintf("%d", l)
				}
				outStr = strings.Join(parts, "/")
			}
			nhStr := "-"
			if len(r.NextHops) > 0 {
				safeNH := make([]string, len(r.NextHops))
				for i, nh := range r.NextHops {
					safeNH[i] = termsafe.SanitizeForDisplay(nh)
				}
				nhStr = strings.Join(safeNH, ",")
			}
			tblStr := termsafe.SanitizeForDisplay(r.Table)
			if tblStr == "" {
				tblStr = "-"
			}
			src := termsafe.SanitizeForDisplay(r.Source)
			if src == "" {
				src = "static"
			}
			fmt.Fprintf(&b, "  %-10d %-10s %-18s %-20s %-16s %-10s %10d %12d\n",
				r.InLabel, termsafe.SanitizeForDisplay(r.Action), outStr, nhStr, tblStr, src, r.Packets, r.Bytes)
		}
	}
	if summary != nil {
		fmt.Fprintf(&b, "\nMPLS dataplane counters:\n")
		fmt.Fprintf(&b, "  Switched:  %d packets (%d bytes)\n", summary.SwitchedPackets, summary.SwitchedBytes)
		fmt.Fprintf(&b, "  Imposed:   %d packets (%d bytes)\n", summary.ImposedPackets, summary.ImposedBytes)
		fmt.Fprintf(&b, "  Disposed:  %d v4 / %d v6 packets (%d bytes)\n",
			summary.DisposedV4Packets, summary.DisposedV6Packets, summary.DisposedBytes)
		fmt.Fprintf(&b, "  Drops:     %d packets\n", summary.DropsTotal)
	}
	return b.String()
}

// FormatMPLSLSPs renders `show mpls lsp` with terminal display sanitization.
func FormatMPLSLSPs(cfg *config.Config) string {
	var b strings.Builder
	var lsps []*config.MPLSLSPConfig
	if cfg != nil && cfg.Protocols.MPLS != nil {
		lsps = cfg.Protocols.MPLS.LSPs
	}
	inactive := 0
	for _, lsp := range lsps {
		if lsp != nil && !mplsLSPIsInstallable(lsp) {
			inactive++
		}
	}
	if inactive > 0 {
		fmt.Fprintf(&b, "MPLS LSPs: %d configured (%d inactive)\n", len(lsps), inactive)
	} else {
		fmt.Fprintf(&b, "MPLS LSPs: %d configured\n", len(lsps))
	}
	if len(lsps) == 0 {
		b.WriteString("  (no MPLS LSPs configured)\n")
		return b.String()
	}
	fmt.Fprintf(&b, "  %-20s %-18s %-18s %-16s %-10s %-20s\n",
		"Name", "To", "Next-Hop", "Labels", "TTL-Mode", "State")
	for _, lsp := range lsps {
		if lsp == nil {
			continue
		}
		parts := make([]string, len(lsp.OutLabels))
		for i, l := range lsp.OutLabels {
			parts[i] = fmt.Sprintf("%d", l)
		}
		lblStr := "-"
		if len(parts) > 0 {
			lblStr = strings.Join(parts, "/")
		}
		toStr := termsafe.SanitizeForDisplay(lsp.To)
		if toStr == "" {
			toStr = "-"
		}
		nhStr := termsafe.SanitizeForDisplay(lsp.NextHop)
		if nhStr == "" {
			nhStr = termsafe.SanitizeForDisplay(lsp.Interface)
		}
		if nhStr == "" {
			nhStr = "-"
		}
		ttl := termsafe.SanitizeForDisplay(lsp.TTLMode)
		if ttl == "" {
			ttl = "uniform"
		}
		state := "configured"
		if !mplsLSPIsInstallable(lsp) {
			state = "inactive (incomplete)"
		}
		fmt.Fprintf(&b, "  %-20s %-18s %-18s %-16s %-10s %-20s\n",
			termsafe.SanitizeForDisplay(lsp.Name),
			toStr,
			nhStr,
			lblStr,
			ttl,
			state)
	}
	return b.String()
}

func mplsLSPIsInstallable(lsp *config.MPLSLSPConfig) bool {
	return lsp != nil &&
		strings.TrimSpace(lsp.To) != "" &&
		len(lsp.OutLabels) > 0 &&
		(strings.TrimSpace(lsp.NextHop) != "" || strings.TrimSpace(lsp.Interface) != "")
}

// ConfiguredMPLSInterfaces returns the deduplicated, sorted union of all
// MPLS-enabled interface names from both enabled `family mpls` units (honoring
// interface and unit disable flags) and `protocols mpls interface` (#20860).
func ConfiguredMPLSInterfaces(cfg *config.Config) []string {
	if cfg == nil {
		return nil
	}
	set := make(map[string]struct{})
	for ifName, iface := range cfg.Interfaces.Interfaces {
		if iface == nil || iface.Disable {
			continue
		}
		for unitNum, unit := range iface.Units {
			if unit == nil || unit.Disable || !unit.FamilyMPLS {
				continue
			}
			set[fmt.Sprintf("%s.%d", ifName, unitNum)] = struct{}{}
		}
	}
	if cfg.Protocols.MPLS != nil {
		for _, name := range cfg.Protocols.MPLS.Interfaces {
			if name != "" {
				set[name] = struct{}{}
			}
		}
	}
	if len(set) == 0 {
		return nil
	}
	out := make([]string, 0, len(set))
	for name := range set {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// FormatMPLSInterfaces renders `show mpls interface` with terminal display
// sanitization and real operational state derived from live dataplane
// membership plus kernel link state (#20436). A nil liveIfaces slice indicates
// that live dataplane status could not be fetched (reported as "Dataplane
// unavailable" rather than "Up"); a non-nil slice represents an authoritative
// live dataplane list.
func FormatMPLSInterfaces(cfg *config.Config, liveIfaces []string) string {
	liveAvailable := liveIfaces != nil
	liveSet := make(map[string]bool, len(liveIfaces))
	set := make(map[string]struct{})
	for _, name := range ConfiguredMPLSInterfaces(cfg) {
		set[name] = struct{}{}
	}
	for _, name := range liveIfaces {
		if name != "" {
			set[name] = struct{}{}
			liveSet[name] = true
			liveSet[config.LinuxIfName(name)] = true
			if cfg != nil {
				if resolved := cfg.ResolveKernelIfName(name); resolved != "" {
					liveSet[resolved] = true
				}
			}
		}
	}
	ifaces := make([]string, 0, len(set))
	for name := range set {
		ifaces = append(ifaces, name)
	}
	sort.Strings(ifaces)

	var b strings.Builder
	fmt.Fprintf(&b, "MPLS interfaces: %d configured/active\n", len(ifaces))
	if len(ifaces) == 0 {
		b.WriteString("  (no MPLS-enabled interfaces)\n")
		return b.String()
	}
	fmt.Fprintf(&b, "  %-20s %-24s\n", "Interface", "State")
	for _, name := range ifaces {
		inLive := liveSet[name] || liveSet[config.LinuxIfName(name)]
		if !inLive && cfg != nil {
			if resolved := cfg.ResolveKernelIfName(name); resolved != "" {
				inLive = liveSet[resolved]
			}
		}
		state := mplsInterfaceOperationalState(cfg, name, liveAvailable, inLive)
		fmt.Fprintf(&b, "  %-20s %-24s\n", termsafe.SanitizeForDisplay(name), state)
	}
	return b.String()
}

func mplsInterfaceOperationalState(cfg *config.Config, name string, liveAvailable, inLive bool) string {
	if !liveAvailable {
		return "Dataplane unavailable"
	}
	present, up, err := lookupMPLSInterfaceLinkState(cfg, name)
	if err != nil {
		return "Unknown"
	}
	if !present {
		return "Not present"
	}
	if !up {
		return "Down"
	}
	if !inLive {
		return "Down (not active)"
	}
	return "Up"
}

func lookupMPLSInterfaceLinkState(cfg *config.Config, name string) (present bool, up bool, err error) {
	candidates := make([]string, 0, 4)
	addCand := func(c string) {
		if c == "" {
			return
		}
		for _, existing := range candidates {
			if existing == c {
				return
			}
		}
		candidates = append(candidates, c)
	}
	if cfg != nil {
		addCand(cfg.ResolveKernelIfName(name))
	}
	addCand(config.LinuxIfName(name))
	if strings.HasSuffix(name, ".0") {
		addCand(config.LinuxIfName(strings.TrimSuffix(name, ".0")))
	}
	addCand(name)

	for _, cand := range candidates {
		link, lerr := mplsInterfaceLinkByNameFn(cand)
		if lerr == nil && link != nil {
			attrs := link.Attrs()
			isUp := attrs != nil &&
				attrs.Flags&net.FlagUp != 0 &&
				attrs.OperState != netlink.OperDown &&
				attrs.OperState != netlink.OperLowerLayerDown
			return true, isUp, nil
		}
		var nf netlink.LinkNotFoundError
		if errors.As(lerr, &nf) || errors.Is(lerr, unix.ENODEV) {
			continue
		}
		return false, false, lerr
	}
	return false, false, nil
}
