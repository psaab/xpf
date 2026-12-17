// Package lacpshow renders operational IEEE 802.1AX LACP and 802.3ad ae*
// aggregated-ethernet status tables shared by pkg/cli and pkg/grpcapi (#20932).
package lacpshow

import (
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"github.com/psaab/xpf/pkg/config"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	"github.com/psaab/xpf/pkg/termsafe"
)

// StatusSource extracts live PktIOStatusWire when backed by a userspace dataplane.
type StatusSource interface {
	PktIOStatus() (*dpuserspace.PktIOStatusWire, error)
}

// QueryPktIOStatus safely queries live PktIO/LACP status from any dataplane
// handle implementing either Manager() *userspace.Manager or PktIOStatus().
func QueryPktIOStatus(dp any) *dpuserspace.PktIOStatusWire {
	if dp == nil {
		return nil
	}
	if src, ok := dp.(StatusSource); ok {
		if st, err := src.PktIOStatus(); err == nil {
			return st
		}
	}
	if adapter, ok := dp.(interface {
		Manager() *dpuserspace.Manager
	}); ok {
		if mgr := adapter.Manager(); mgr != nil {
			if st, err := mgr.PktIOStatus(); err == nil {
				return st
			}
		}
	}
	return nil
}

func liveBondMap(st *dpuserspace.PktIOStatusWire) map[string]dpuserspace.PktIOLACPBondStatusWire {
	out := make(map[string]dpuserspace.PktIOLACPBondStatusWire)
	if st == nil {
		return out
	}
	for _, b := range st.LACPBonds {
		out[b.Name] = b
	}
	return out
}

func matchesFilter(name, filter string) bool {
	if filter == "" {
		return true
	}
	return name == filter || config.LinuxIfName(name) == config.LinuxIfName(filter)
}

// RenderInterfaces writes `show lacp interfaces [<ae>]` output.
func RenderInterfaces(w io.Writer, cfg *config.Config, st *dpuserspace.PktIOStatusWire, filter string) {
	liveByName := liveBondMap(st)
	specs := cfg.AEBondSpecs()

	rendered := 0
	seen := make(map[string]bool)
	for _, spec := range specs {
		if !matchesFilter(spec.Name, filter) {
			continue
		}
		seen[spec.Name] = true
		if live, ok := liveByName[spec.Name]; ok {
			renderLiveLACPInterface(w, live)
		} else {
			renderConfiguredAEInterface(w, spec)
		}
		rendered++
	}
	// Also render any live LACP bonds not present in cfg (e.g. helper-only test fixtures).
	if st != nil {
		for _, live := range st.LACPBonds {
			if seen[live.Name] || !matchesFilter(live.Name, filter) {
				continue
			}
			renderLiveLACPInterface(w, live)
			rendered++
		}
	}
	if rendered == 0 {
		if filter != "" {
			fmt.Fprintf(w, "No LACP aggregate interface matching %s\n", termsafe.SanitizeForDisplay(filter))
		} else {
			fmt.Fprintln(w, "No LACP aggregate interfaces configured")
		}
		return
	}
	fmt.Fprintln(w, "flags: A active, F fast rate, G can aggregate, S in sync, C collecting, D distributing, d no partner heard, e partner timing out")
}

func renderLiveLACPInterface(w io.Writer, b dpuserspace.PktIOLACPBondStatusWire) {
	name := termsafe.SanitizeForDisplay(b.Name)
	mode := termsafe.SanitizeForDisplay(b.Mode)
	rate := termsafe.SanitizeForDisplay(b.Rate)
	sysMAC := termsafe.SanitizeForDisplay(b.SystemMAC)
	state := termsafe.SanitizeForDisplay(b.State)
	fmt.Fprintf(w, "Aggregated interface: %s (state: %s, lacp: %s, rate: %s, system: %d %s, key: %d",
		name, state, mode, rate, b.SystemPriority, sysMAC, b.Key)
	if b.MinLinks > 0 {
		fmt.Fprintf(w, ", min-links: %d", b.MinLinks)
	}
	if b.RxDropped > 0 {
		fmt.Fprintf(w, ", rx-dropped: %d", b.RxDropped)
	}
	fmt.Fprintln(w, ")")
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "  BOND\tMEMBER\tSTATE\tFLAGS\tPARTNER\tKEY\tPORT\tPARTNER-FLAGS")
	for _, m := range b.Members {
		partner, key, port, pflags := "-", "-", "-", "-"
		if m.HasPartner {
			partner = fmt.Sprintf("%d %s", m.PartnerSystemPriority, termsafe.SanitizeForDisplay(m.PartnerSystem))
			key = fmt.Sprintf("%d", m.PartnerKey)
			port = fmt.Sprintf("%d", m.PartnerPort)
			pflags = termsafe.SanitizeForDisplay(m.PartnerFlags)
		}
		st := m.Detail
		if st == "" {
			st = m.State
		}
		fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
			name,
			termsafe.SanitizeForDisplay(m.Name),
			termsafe.SanitizeForDisplay(st),
			termsafe.SanitizeForDisplay(m.ActorFlags),
			partner, key, port, pflags)
	}
	_ = tw.Flush()
	fmt.Fprintln(w)
}

func renderConfiguredAEInterface(w io.Writer, spec config.AEBondSpec) {
	mode := spec.LACPMode
	if mode == "" {
		mode = "static"
	}
	fmt.Fprintf(w, "Aggregated interface: %s (state: configured, lacp: %s, rate: %s, system-priority: %d",
		termsafe.SanitizeForDisplay(spec.Name), termsafe.SanitizeForDisplay(mode), termsafe.SanitizeForDisplay(spec.LACPRate), spec.LACPSystemPriority)
	if spec.MinimumLinks > 0 {
		fmt.Fprintf(w, ", min-links: %d", spec.MinimumLinks)
	}
	fmt.Fprintln(w, ")")
	if len(spec.Members) == 0 {
		fmt.Fprintln(w, "  (no member interfaces bound)")
		fmt.Fprintln(w)
		return
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "  BOND\tMEMBER\tSTATE\tFLAGS\tPARTNER\tKEY\tPORT\tPARTNER-FLAGS")
	for _, m := range spec.Members {
		fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\t-\t-\t-\t-\n",
			termsafe.SanitizeForDisplay(spec.Name), termsafe.SanitizeForDisplay(m), "detached (no live helper)", "--------")
	}
	_ = tw.Flush()
	fmt.Fprintln(w)
}

// RenderStatistics writes `show lacp statistics [<ae>]` output.
func RenderStatistics(w io.Writer, cfg *config.Config, st *dpuserspace.PktIOStatusWire, filter string) {
	liveByName := liveBondMap(st)
	specs := cfg.AEBondSpecs()
	rendered := 0
	seen := make(map[string]bool)

	for _, spec := range specs {
		if !matchesFilter(spec.Name, filter) {
			continue
		}
		seen[spec.Name] = true
		if live, ok := liveByName[spec.Name]; ok {
			renderLiveLACPStats(w, live)
		} else {
			fmt.Fprintf(w, "Aggregated interface: %s\n", termsafe.SanitizeForDisplay(spec.Name))
			tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
			fmt.Fprintln(tw, "  MEMBER\tRX-PDU\tTX-PDU\tRX-BAD\tRX-LOOP\tRX-MARKER\tEXPIRED")
			for _, m := range spec.Members {
				fmt.Fprintf(tw, "  %s\t0\t0\t0\t0\t0\t0\n", termsafe.SanitizeForDisplay(m))
			}
			_ = tw.Flush()
			fmt.Fprintln(w)
		}
		rendered++
	}
	if st != nil {
		for _, live := range st.LACPBonds {
			if seen[live.Name] || !matchesFilter(live.Name, filter) {
				continue
			}
			renderLiveLACPStats(w, live)
			rendered++
		}
	}
	if rendered == 0 {
		if filter != "" {
			fmt.Fprintf(w, "No LACP aggregate interface matching %s\n", termsafe.SanitizeForDisplay(filter))
		} else {
			fmt.Fprintln(w, "No LACP aggregate interfaces configured")
		}
		return
	}
	if st != nil && (st.LACPRxBlockedDrops > 0 || st.LACPTxBlockedDrops > 0) {
		fmt.Fprintf(w, "Dataplane LACP gate drops: rx-not-collecting=%d tx-not-distributing=%d\n",
			st.LACPRxBlockedDrops, st.LACPTxBlockedDrops)
	}
}

func renderLiveLACPStats(w io.Writer, b dpuserspace.PktIOLACPBondStatusWire) {
	fmt.Fprintf(w, "Aggregated interface: %s (rx-dropped: %d)\n", termsafe.SanitizeForDisplay(b.Name), b.RxDropped)
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "  MEMBER\tRX-PDU\tTX-PDU\tRX-BAD\tRX-LOOP\tRX-MARKER\tEXPIRED")
	for _, m := range b.Members {
		fmt.Fprintf(tw, "  %s\t%d\t%d\t%d\t%d\t%d\t%d\n",
			termsafe.SanitizeForDisplay(m.Name), m.RxPDUs, m.TxPDUs, m.RxBad, m.RxLoop, m.RxMarker, m.Expiries)
	}
	_ = tw.Flush()
	fmt.Fprintln(w)
}

func renderAEDetailLines(w io.Writer, spec config.AEBondSpec, liveByName map[string]dpuserspace.PktIOLACPBondStatusWire) {
	mode := spec.LACPMode
	if mode == "" {
		mode = "static"
	}
	fmt.Fprintf(w, "  Aggregated-ethernet: mode %s, lacp %s, periodic %s, system-priority %d",
		termsafe.SanitizeForDisplay(spec.BondMode), termsafe.SanitizeForDisplay(mode), termsafe.SanitizeForDisplay(spec.LACPRate), spec.LACPSystemPriority)
	if spec.MinimumLinks > 0 {
		fmt.Fprintf(w, ", minimum-links %d", spec.MinimumLinks)
	}
	fmt.Fprintln(w)
	if len(spec.Members) > 0 {
		sanitized := make([]string, len(spec.Members))
		for i, m := range spec.Members {
			sanitized[i] = termsafe.SanitizeForDisplay(m)
		}
		fmt.Fprintf(w, "    Member links: %s\n", strings.Join(sanitized, ", "))
	}
	if live, ok := liveByName[spec.Name]; ok {
		fmt.Fprintf(w, "    LACP bundle state: %s (system %d %s, key %d)\n",
			termsafe.SanitizeForDisplay(live.State), live.SystemPriority, termsafe.SanitizeForDisplay(live.SystemMAC), live.Key)
		for _, m := range live.Members {
			detail := m.Detail
			if detail == "" {
				detail = m.State
			}
			fmt.Fprintf(w, "      %s: %s [flags %s]\n",
				termsafe.SanitizeForDisplay(m.Name), termsafe.SanitizeForDisplay(detail), termsafe.SanitizeForDisplay(m.ActorFlags))
		}
	}
}

// RenderAEDetailForInterface renders the `Aggregated-ethernet` section inline
// under the matching `ae*` interface entry in `show interfaces detail` /
// `extensive`. Returns true when ifName matched a configured `ae*` aggregate (#20932).
func RenderAEDetailForInterface(w io.Writer, cfg *config.Config, st *dpuserspace.PktIOStatusWire, ifName string) bool {
	if cfg == nil || ifName == "" {
		return false
	}
	specs := cfg.AEBondSpecs()
	if len(specs) == 0 {
		return false
	}
	liveByName := liveBondMap(st)
	for _, spec := range specs {
		if matchesFilter(spec.Name, ifName) {
			renderAEDetailLines(w, spec, liveByName)
			return true
		}
	}
	return false
}

// RenderSyntheticAEDetailBlocks renders standalone `Physical interface: aeX` +
// `Aggregated-ethernet` blocks for configured `ae*` interfaces whose kernel
// bond device was absent from the netlink link walk (`!rendered[spec.Name]`).
// Returns true if any synthetic block was written (#20932).
func RenderSyntheticAEDetailBlocks(w io.Writer, cfg *config.Config, st *dpuserspace.PktIOStatusWire, filterName string, rendered map[string]bool) bool {
	if cfg == nil {
		return false
	}
	specs := cfg.AEBondSpecs()
	if len(specs) == 0 {
		return false
	}
	liveByName := liveBondMap(st)
	wrote := false
	for _, spec := range specs {
		if rendered[spec.Name] || rendered[spec.LinuxName] {
			continue
		}
		if filterName != "" && !matchesFilter(spec.Name, filterName) {
			continue
		}
		adminStr := "Enabled"
		if spec.Disable {
			adminStr = "Disabled"
		}
		linkStr := "Down"
		if live, ok := liveByName[spec.Name]; ok && live.State == "up" {
			linkStr = "Up"
		}
		fmt.Fprintf(w, "Physical interface: %s, %s, Physical link is %s\n",
			termsafe.SanitizeForDisplay(spec.Name), adminStr, linkStr)
		if spec.Description != "" {
			fmt.Fprintf(w, "  Description: %s\n", termsafe.SanitizeForDisplay(spec.Description))
		}
		renderAEDetailLines(w, spec, liveByName)
		fmt.Fprintln(w)
		wrote = true
	}
	return wrote
}

// RenderAEDetailBlock renders the `Aggregated-ethernet` section for configured
// 802.3ad aggregates matching filterName. Returns true if anything was written.
func RenderAEDetailBlock(w io.Writer, cfg *config.Config, st *dpuserspace.PktIOStatusWire, filterName string) bool {
	if cfg == nil {
		return false
	}
	specs := cfg.AEBondSpecs()
	if len(specs) == 0 {
		return false
	}
	liveByName := liveBondMap(st)
	rendered := false
	for _, spec := range specs {
		if filterName != "" && !matchesFilter(spec.Name, filterName) {
			continue
		}
		renderAEDetailLines(w, spec, liveByName)
		rendered = true
	}
	return rendered
}
