package config

import (
	"fmt"
	"sort"
	"strings"
)

// #10816 — commit-time advisory for an interface-level GRE tunnel whose
// inheriting units carry different input filters.
//
// MODEL (decided here, pinned in userspace-dp): decap attribution is per
// tunnel DEFINITION, not per unit. The emitter fans one *TunnelConfig out to
// one row per unit, and every row shares one decap identity (source,
// destination, key, transport VRF — #10654 guarantees no second DEFINITION
// shares it, rejecting same-identity per-unit clones). The Rust matcher
// returns the first row in snapshot order (lowest unit number), and the
// inner packet is adjudicated as ingressing on THAT row's logical unit: its
// zone, input filter, and counters. Sibling units are addressing/egress
// constructs; they never receive decap attribution.
//
// WHY ZONES NEED NO ADVISORY HERE: inheriting units share the tunnel's
// kernel device (TunnelNameMap), so cross-zone inheriting units are a
// #7509 contested parent — left UNZONED and DENIED, with #7509's own
// warning. Same-zone attribution is identical whichever row wins. Zones
// are safe; per-unit INPUT FILTERS are not: two inheriting units in one
// zone with different `family inet filter input` names silently police
// everything under the first-sorting unit's filter while the sibling's
// filter never sees a packet. That is what this advisory flags.
//
// SCOPE (narrow by construction):
//   - GRE-kind interface tunnels only (`gre`/`ip6gre`, mirroring the
//     #10654 mode predicate). WireGuard emits one row, never fans out;
//     `ipip` rows are not decap-indexed.
//   - INHERITING units only (unit.Tunnel == nil): units with their own
//     stanza are separate definitions — same-identity clones are already
//     rejected by #10654, distinct ones decap into their own bucket and
//     their filters apply normally.
//   - Input filters (v4 + v6) are decapsulated on the first-sorting unit row
//     (shadow advisory below, gated on non-contested bases because #7509
//     already denies contested transit).
//   - Output filters (v4 + v6) share one kernel netdev ifindex across all
//     inheriting GRE units, and the Rust filter compiler (#16847) refuses the
//     ENTIRE snapshot with InterfaceFilterSharedIfindexConflict whenever
//     inheriting units do not all name the same output filter (including one
//     named filter vs an unfiltered `<none>` sibling). The output-conflict
//     advisory below reports that exact constraint before apply time (#20521).
//   - Per-unit host-inbound overrides are intentionally not covered here.
func appendGreUnitFilterShadowAdvisoryLocked(cfg *Config, opts compileOpts) {
	_ = opts
	if cfg == nil || cfg.Interfaces.Interfaces == nil {
		return
	}
	tunnelNames := tunnelNameMapFn(cfg)
	contested := contestedTrunkZonesWithMaps(cfg, InterfaceZoneMap(cfg), tunnelNames)
	bases := make([]string, 0, len(cfg.Interfaces.Interfaces))
	for base := range cfg.Interfaces.Interfaces {
		bases = append(bases, base)
	}
	sort.Strings(bases)
	for _, base := range bases {
		ifc := cfg.Interfaces.Interfaces[base]
		if ifc == nil || ifc.Tunnel == nil {
			continue
		}
		if ifc.Tunnel.Mode != TunnelModeGRE && ifc.Tunnel.Mode != TunnelModeIP6GRE {
			continue
		}
		if len(ifc.Units) < 2 {
			continue
		}
		unitNums := make([]int, 0, len(ifc.Units))
		for unitNum, unit := range ifc.Units {
			if unit == nil || unit.Tunnel != nil {
				continue
			}
			unitNums = append(unitNums, unitNum)
		}
		if len(unitNums) < 2 {
			continue
		}
		sort.Ints(unitNums)
		first := ifc.Units[unitNums[0]]

		// #10816: input-filter shadow advisory (skip #7509 contested parents).
		if _, isContested := contested[base]; !isContested {
			var shadowed []string
			for _, unitNum := range unitNums[1:] {
				unit := ifc.Units[unitNum]
				if unit.FilterInputV4 != first.FilterInputV4 ||
					unit.FilterInputV6 != first.FilterInputV6 {
					shadowed = append(shadowed, fmt.Sprintf("%s.%d", base, unitNum))
				}
			}
			if len(shadowed) > 0 {
				cfg.Warnings = append(cfg.Warnings, fmt.Sprintf(
					"interface %s: inheriting GRE units carry different input filters "+
						"but share one decap identity: inbound frames attribute to the "+
						"first-sorting unit row (%s.%d), so the input filter on %s never "+
						"sees a packet (#10816). Use one input filter across the "+
						"inheriting units, or give each filtered unit its own tunnel "+
						"definition with a distinct outer pair or GRE key.",
					base, base, unitNums[0], strings.Join(shadowed, ", ")))
			}
		}

		// #20521 / #16847: GRE output filters share one kernel netdev ifindex
		// across inheriting units; Rust rejects the whole snapshot with
		// InterfaceFilterSharedIfindexConflict on any disagreeing output claim
		// (including a named filter vs an unfiltered `<none>` sibling).
		type outputHook struct {
			family string
			get    func(*InterfaceUnit) string
		}
		outHooks := []outputHook{
			{"inet", func(u *InterfaceUnit) string { return u.FilterOutputV4 }},
			{"inet6", func(u *InterfaceUnit) string { return u.FilterOutputV6 }},
		}
		renderName := func(name string) string {
			if name == "" {
				return "<none>"
			}
			return name
		}
		var outConflicts []string
		for _, h := range outHooks {
			firstName := h.get(first)
			for _, unitNum := range unitNums[1:] {
				name := h.get(ifc.Units[unitNum])
				if name != firstName {
					outConflicts = append(outConflicts, fmt.Sprintf(
						"%s output: %s.%d names %q, %s.%d names %q",
						h.family, base, unitNums[0], renderName(firstName), base, unitNum, renderName(name)))
					break
				}
			}
		}
		if len(outConflicts) > 0 {
			cfg.Warnings = append(cfg.Warnings, fmt.Sprintf(
				"interface %s: inheriting GRE units sharing one tunnel device (one ifindex) "+
					"do not all name the same output filter (%s) — the dataplane keys "+
					"interface output filters by ifindex alone, so the snapshot will be "+
					"refused with InterfaceFilterSharedIfindexConflict (#16847/#20521). "+
					"Name the same output filter per family on every inheriting unit of %s, "+
					"or give each filtered unit its own tunnel definition.",
				base, strings.Join(outConflicts, "; "), base))
		}
	}
}
