package userspace

import (
	"fmt"
	"net"
	"sort"

	"github.com/psaab/xpf/pkg/config"
)

func hasConfiguredStaticNeighbors(cfg *config.Config) bool {
	if cfg == nil {
		return false
	}
	for _, iface := range cfg.Interfaces.Interfaces {
		if iface == nil || iface.Disable {
			continue
		}
		for _, unit := range iface.Units {
			if unit != nil && !unit.Disable && len(unit.StaticNeighbors) > 0 {
				return true
			}
		}
	}
	return false
}

// appendConfiguredStaticNeighbors emits config-driven static ARP (IPv4) and
// static ND (IPv6) entries from `interfaces <if> unit <u> family inet/inet6
// address ... arp/neighbor <ip> mac <mac>` as permanent NeighborSnapshot rows
// (#19587). Static entries are emitted before kernel neighbor dumps and marked
// in `seen` so they take precedence over any dynamic kernel entry for the same
// `(ifindex, ip)` and are installed as permanent, GC-immune entries in
// userspace-dp.
func appendConfiguredStaticNeighbors(
	cfg *config.Config,
	ifaces []InterfaceSnapshot,
	out []NeighborSnapshot,
	seen map[string]bool,
) []NeighborSnapshot {
	if !hasConfiguredStaticNeighbors(cfg) {
		return out
	}
	if len(ifaces) == 0 {
		ifaces = buildInterfaceSnapshots(cfg)
	}
	rowByUnit := make(map[string]InterfaceSnapshot, len(ifaces))
	for _, row := range ifaces {
		if row.IsUnit {
			rowByUnit[row.Name] = row
		}
	}
	names := make([]string, 0, len(cfg.Interfaces.Interfaces))
	for name := range cfg.Interfaces.Interfaces {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		iface := cfg.Interfaces.Interfaces[name]
		if iface == nil || iface.Disable || len(iface.Units) == 0 {
			continue
		}
		unitNums := make([]int, 0, len(iface.Units))
		for unitNum := range iface.Units {
			unitNums = append(unitNums, unitNum)
		}
		sort.Ints(unitNums)
		for _, unitNum := range unitNums {
			unit := iface.Units[unitNum]
			if unit == nil || unit.Disable || len(unit.StaticNeighbors) == 0 {
				continue
			}
			unitName := fmt.Sprintf("%s.%d", name, unitNum)
			linuxName := snapshotLinuxName(cfg, name, iface, unit)
			ifindex := 0
			if row, ok := rowByUnit[unitName]; ok && row.Ifindex > 0 {
				if row.AdminDisabled {
					continue
				}
				ifindex = row.Ifindex
				if row.LinuxName != "" {
					linuxName = row.LinuxName
				}
			} else if !config.IsLogicalTunnelInterface(name) {
				link, err := neighborLinkByNameFn(linuxName)
				if err != nil || link == nil {
					if unit.VlanID > 0 && unit.InnerVlanID > 0 {
						continue
					}
					parentName := snapshotLinuxName(cfg, name, iface, nil)
					link, err = neighborLinkByNameFn(parentName)
					if err != nil || link == nil {
						continue
					}
					linuxName = parentName
				}
				ifindex = link.Attrs().Index
			}
			if ifindex <= 0 {
				continue
			}
			for _, sn := range unit.StaticNeighbors {
				parsedIP := net.ParseIP(sn.IP)
				if parsedIP == nil {
					continue
				}
				if err := config.ValidateStaticNeighborMAC(sn.MAC); err != nil {
					continue
				}
				fam := sn.Family
				if fam == "" {
					if parsedIP.To4() != nil {
						fam = "inet"
					} else {
						fam = "inet6"
					}
				}
				if (fam == "inet" && parsedIP.To4() == nil) || (fam == "inet6" && parsedIP.To4() != nil) {
					continue
				}
				key := fmt.Sprintf("%d/%s", ifindex, parsedIP.String())
				if seen[key] {
					continue
				}
				seen[key] = true
				out = append(out, NeighborSnapshot{
					Interface: linuxName,
					Ifindex:   ifindex,
					Family:    fam,
					IP:        parsedIP.String(),
					MAC:       sn.MAC,
					State:     "permanent",
					Router:    false,
					LinkLocal: parsedIP.IsLinkLocalUnicast(),
				})
			}
		}
	}
	return out
}
