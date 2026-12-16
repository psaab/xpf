package userspace

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sort"

	"github.com/psaab/xpf/pkg/config"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

type staticKernelNeighborKey struct {
	ifindex int
	ip      string
}

type staticKernelNeighborSpec struct {
	ifindex   int
	linuxName string
	family    int
	ip        net.IP
	mac       net.HardwareAddr
}

// Package-level seams for kernel neighbor reconciliation unit tests (#20082).
var (
	staticNeighborSetFn = netlink.NeighSet
	staticNeighborDelFn = netlink.NeighDel
)

// collectDesiredStaticKernelNeighbors20082 derives the desired set of
// config-authored static ARP/ND kernel NUD_PERMANENT entries for real kernel
// local-terminating interfaces (#20082). Synthetic pure-userspace interfaces
// (LogicalOnly QinQ without a kernel child, lt-* virtual loopbacks, virtual
// IRB band) are skipped because they have no kernel netdev; dynamic neighbors
// are never touched.
func collectDesiredStaticKernelNeighbors20082(
	cfg *config.Config,
	ifaces []InterfaceSnapshot,
) map[staticKernelNeighborKey]staticKernelNeighborSpec {
	if !hasConfiguredStaticNeighbors(cfg) {
		return nil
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

	desired := make(map[staticKernelNeighborKey]staticKernelNeighborSpec)
	for _, name := range names {
		iface := cfg.Interfaces.Interfaces[name]
		if iface == nil || iface.Disable || len(iface.Units) == 0 || config.IsLogicalTunnelInterface(name) {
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
			if row, ok := rowByUnit[unitName]; ok {
				if row.AdminDisabled || row.LogicalOnly || isPureVirtualLoopbackRow(row) || isVirtualIRBInterfaceRow19575(row) {
					continue
				}
				if row.Ifindex > 0 {
					ifindex = row.Ifindex
					if row.LinuxName != "" {
						linuxName = row.LinuxName
					}
				}
			}
			if ifindex <= 0 {
				link, err := neighborLinkByNameFn(linuxName)
				if err != nil || link == nil {
					// Tagged VLAN/QinQ units must never install static neighbors
					// onto their untagged parent NIC (#20082).
					if unit.VlanID > 0 {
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
				mac, err := net.ParseMAC(sn.MAC)
				if err != nil || len(mac) != 6 {
					continue
				}
				isV4 := parsedIP.To4() != nil
				fam := sn.Family
				if fam == "" {
					if isV4 {
						fam = "inet"
					} else {
						fam = "inet6"
					}
				}
				if (fam == "inet" && !isV4) || (fam == "inet6" && isV4) {
					continue
				}
				nlFamily := netlink.FAMILY_V6
				ipBytes := parsedIP.To16()
				if isV4 {
					nlFamily = netlink.FAMILY_V4
					ipBytes = parsedIP.To4()
				}
				key := staticKernelNeighborKey{ifindex: ifindex, ip: parsedIP.String()}
				if _, dup := desired[key]; dup {
					continue
				}
				desired[key] = staticKernelNeighborSpec{
					ifindex:   ifindex,
					linuxName: linuxName,
					family:    nlFamily,
					ip:        ipBytes,
					mac:       mac,
				}
			}
		}
	}
	return desired
}

// reconcileConfiguredStaticKernelNeighbors installs/updates NUD_PERMANENT
// kernel neighbor entries for config-authored static ARP/ND entries and removes
// only previously programmed config-authored entries that were deleted or
// disabled (#20082). Runs off m.mu under staticNeighMu.
func (m *Manager) reconcileConfiguredStaticKernelNeighbors(cfg *config.Config, ifaces []InterfaceSnapshot) {
	if m == nil {
		return
	}
	m.staticNeighMu.Lock()
	defer m.staticNeighMu.Unlock()

	desired := collectDesiredStaticKernelNeighbors20082(cfg, ifaces)
	if len(desired) == 0 && len(m.staticKernelNeighbors) == 0 {
		return
	}

	nextInstalled := make(map[staticKernelNeighborKey]staticKernelNeighborSpec, len(desired))
	for key, spec := range desired {
		if prev, ok := m.staticKernelNeighbors[key]; ok &&
			prev.family == spec.family && bytes.Equal(prev.mac, spec.mac) {
			nextInstalled[key] = prev
			continue
		}
		neigh := &netlink.Neigh{
			LinkIndex:    spec.ifindex,
			Family:       spec.family,
			State:        netlink.NUD_PERMANENT,
			IP:           spec.ip,
			HardwareAddr: spec.mac,
		}
		if err := staticNeighborSetFn(neigh); err != nil {
			slog.Warn("userspace: failed to install permanent kernel static neighbor",
				"interface", spec.linuxName, "ifindex", spec.ifindex,
				"ip", key.ip, "mac", spec.mac.String(), "err", err)
			// Retain any previously installed permanent entry so a failed MAC
			// update does not lose tracking for subsequent retries or removals (#20082).
			if prev, hadPrev := m.staticKernelNeighbors[key]; hadPrev {
				nextInstalled[key] = prev
			}
			continue
		}
		nextInstalled[key] = spec
	}

	for key, prev := range m.staticKernelNeighbors {
		if _, keep := desired[key]; keep {
			continue
		}
		neigh := &netlink.Neigh{
			LinkIndex:    prev.ifindex,
			Family:       prev.family,
			State:        netlink.NUD_PERMANENT,
			IP:           prev.ip,
			HardwareAddr: prev.mac,
		}
		if err := staticNeighborDelFn(neigh); err != nil &&
			!errors.Is(err, unix.ENOENT) && !errors.Is(err, unix.ESRCH) {
			slog.Warn("userspace: failed to remove obsolete permanent kernel static neighbor",
				"interface", prev.linuxName, "ifindex", prev.ifindex,
				"ip", key.ip, "err", err)
			// Retain in nextInstalled so subsequent reconciles retry removal
			// instead of leaking a permanent kernel entry (#20082).
			nextInstalled[key] = prev
		}
	}

	if len(nextInstalled) == 0 {
		m.staticKernelNeighbors = nil
	} else {
		m.staticKernelNeighbors = nextInstalled
	}
}
