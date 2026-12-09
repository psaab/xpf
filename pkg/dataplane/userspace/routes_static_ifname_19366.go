package userspace

import (
	"slices"
	"sort"
	"strings"

	"github.com/psaab/xpf/pkg/config"
)

type liveLinuxTarget19366 struct {
	unitNames []string
	baseNames []string
}

// staticNextHopInterfaceIndex19366 aligns static-route next-hop interface
// references in userspace route snapshots with FRR's Config.ResolveKernelIfName
// (#19366).
//
// Resolution rules:
//  1. Exact snapshot row Name matches pass through verbatim (preserving
//     authored unit refs like `ge-0/0/1.100`, `reth0.100`, bondless RETH
//     synthetic ifindexes, `st0.0`, `ge-0/0/5.0`, and synthetic Ifindex:0
//     unit-test rows).
//  2. Do NOT short-circuit on arbitrary unit LinuxName matches: when one
//     interface has overlapping unit numbers and VLAN IDs (e.g. unit 50
//     vlan-id 99 and unit 100 vlan-id 50), a Linux-spelled unit ref like
//     `ge-0-0-1.50` resolves in FRR to unit 50 (`ge-0-0-1.99`), never VLAN 50.
//  3. Honor declared dotted top-level interfaces (`ge-0/0/5.0` via dash-spelled
//     `ge-0-0-5.0`) before unit parsing, matching FRR's DeclaredNetdevs order.
//  4. Otherwise resolve via ResolveKernelIfNameWith (plus unmodeled `.0`
//     collapse matching FRR) and return the live (`Ifindex > 0`) snapshot row's
//     unique unit Name (or unique base Name, or the kernel name when shared).
//     Returning the unit's authored snapshot Name avoids double-resolution in
//     routeNextHopMeaningOf(..., configSide=true) during learned-route MTU
//     propagation.
type staticNextHopInterfaceIndex19366 struct {
	cfg                 *config.Config
	names               map[string]bool
	declaredDottedLinux map[string]string
	liveByLinux         map[string]*liveLinuxTarget19366
	tunnelNames         map[string]string
	tunnelNamesReady    bool
}

func newStaticNextHopInterfaceIndex19366(cfg *config.Config, interfaces []InterfaceSnapshot) *staticNextHopInterfaceIndex19366 {
	idx := &staticNextHopInterfaceIndex19366{
		cfg:         cfg,
		names:       make(map[string]bool, len(interfaces)),
		liveByLinux: make(map[string]*liveLinuxTarget19366, len(interfaces)),
	}
	if cfg != nil && len(cfg.Interfaces.Interfaces) > 0 {
		keys := make([]string, 0, len(cfg.Interfaces.Interfaces))
		for k, ifc := range cfg.Interfaces.Interfaces {
			if ifc != nil {
				keys = append(keys, k)
			}
		}
		sort.Strings(keys)
		idx.declaredDottedLinux = make(map[string]string)
		for _, k := range keys {
			linuxName := config.LinuxIfName(k)
			if !strings.Contains(linuxName, ".") {
				continue
			}
			// Prefer exact linux-spelled key if both spellings exist; otherwise
			// deterministic sorted first key.
			if _, exists := idx.declaredDottedLinux[linuxName]; !exists || k == linuxName {
				idx.declaredDottedLinux[linuxName] = k
			}
		}
	}
	for _, iface := range interfaces {
		if iface.Name != "" {
			idx.names[iface.Name] = true
		}
		if iface.Ifindex <= 0 || iface.LinuxName == "" {
			continue
		}
		entry := idx.liveByLinux[iface.LinuxName]
		if entry == nil {
			entry = &liveLinuxTarget19366{}
			idx.liveByLinux[iface.LinuxName] = entry
		}
		if iface.Name == "" {
			continue
		}
		isUnit := iface.IsUnit
		if !isUnit && strings.Contains(iface.Name, ".") {
			if cfg == nil || cfg.Interfaces.Interfaces[iface.Name] == nil {
				isUnit = true
			}
		}
		if isUnit {
			if !slices.Contains(entry.unitNames, iface.Name) {
				entry.unitNames = append(entry.unitNames, iface.Name)
			}
		} else {
			if !slices.Contains(entry.baseNames, iface.Name) {
				entry.baseNames = append(entry.baseNames, iface.Name)
			}
		}
	}
	return idx
}

func (idx *staticNextHopInterfaceIndex19366) liveTarget(linuxName string) (string, bool) {
	entry, ok := idx.liveByLinux[linuxName]
	if !ok {
		return "", false
	}
	if len(entry.unitNames) == 1 {
		return entry.unitNames[0], true
	}
	if len(entry.unitNames) == 0 && len(entry.baseNames) == 1 {
		return entry.baseNames[0], true
	}
	return linuxName, true
}

func (idx *staticNextHopInterfaceIndex19366) resolve(ref string) string {
	if ref == "" || idx == nil || idx.names[ref] || idx.cfg == nil {
		return ref
	}
	if declaredKey, ok := idx.declaredDottedLinux[ref]; ok {
		if idx.names[declaredKey] {
			return declaredKey
		}
		if phys, isReth := idx.cfg.ResolveRethBase(declaredKey); isReth {
			if target, live := idx.liveTarget(config.LinuxIfName(phys)); live {
				return target
			}
			return ref
		}
		if target, live := idx.liveTarget(ref); live {
			return target
		}
		return ref
	}
	if !idx.tunnelNamesReady {
		idx.tunnelNames = idx.cfg.TunnelNameMap()
		idx.tunnelNamesReady = true
	}
	resolved := idx.cfg.ResolveKernelIfNameWith(ref, idx.tunnelNames)
	if resolved == "" {
		return ref
	}
	if target, live := idx.liveTarget(resolved); live {
		return target
	}
	if strings.HasSuffix(resolved, ".0") {
		if _, isDotted := idx.declaredDottedLinux[resolved]; !isDotted {
			if _, boundTunnel := idx.cfg.SecureTunnelUnitNetdev(ref); !boundTunnel {
				if target, live := idx.liveTarget(resolved[:len(resolved)-2]); live {
					return target
				}
			}
		}
	}
	return ref
}
