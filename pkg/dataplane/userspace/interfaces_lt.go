package userspace

import (
	"fmt"
	"hash/fnv"

	"github.com/psaab/xpf/pkg/config"
)

const (
	// virtualLoopbackIfindexBase is a deterministic positive synthetic ifindex
	// band for paired virtual loopback (`lt-*`) units that operate entirely
	// inside userspace-dp with zero kernel `veth` netdevs (#19587).
	virtualLoopbackIfindexBase = 1_000_000
	virtualLoopbackIfindexSpan = 900_000
)

// isPureVirtualLoopbackRow reports whether an interface snapshot row belongs to
// a pure userspace paired virtual loopback (`lt-*`) interface that has no
// kernel netdev and must never be bound to AF_XDP or validated via netlink
// (#19587).
func isPureVirtualLoopbackRow(row InterfaceSnapshot) bool {
	return row.PeerIfindex > 0 || config.IsLogicalTunnelInterface(exclusionBaseName(row))
}

// shouldUseLogicalOnlyQinQUnit reports whether a stacked IEEE 802.1ad QinQ
// unit (`outer` + `inner` VLAN) should receive a distinct synthetic
// LogicalOnly ifindex anchored to its physical parent (#19587). Multiple QinQ
// units sharing an outer S-VLAN map to the same `<parent>.<outer>` Linux name
// (or have no Linux VLAN child at all), so giving each `(unit, outer, inner)`
// its own synthetic logical ifindex prevents `Ifindex == 0` drops and key
// collisions in userspace-dp.
func shouldUseLogicalOnlyQinQUnit(unit *config.InterfaceUnit, parentIfindex int) bool {
	return unit != nil && unit.VlanID > 0 && unit.InnerVlanID > 0 && parentIfindex > 0
}

// buildUserspaceQinQIngressIfindexes returns the set of physical bind parent
// ifindexes that own at least one active stacked IEEE 802.1ad QinQ unit
// (`VLANID > 0 && InnerVLANID > 0`). The XDP shim sets bit 2
// (`USERSPACE_INGRESS_IFACE_FLAG_QINQ_ENABLED`) only on these parents so
// non-QinQ interfaces preserve strict #9888/#10655 fail-closed drops (#19587).
func buildUserspaceQinQIngressIfindexes(snapshot *ConfigSnapshot) map[uint32]struct{} {
	if snapshot == nil {
		return nil
	}
	var out map[uint32]struct{}
	for _, iface := range snapshot.Interfaces {
		if iface.AdminDisabled || iface.VLANID <= 0 || iface.InnerVLANID <= 0 {
			continue
		}
		parent := iface.ParentIfindex
		if parent <= 0 {
			parent = iface.Ifindex
		}
		if parent <= 0 {
			continue
		}
		if out == nil {
			out = make(map[uint32]struct{})
		}
		out[uint32(parent)] = struct{}{}
	}
	return out
}

// VirtualLoopbackIfindex derives a deterministic positive synthetic ifindex
// for a paired `lt-*` logical unit when no kernel netdev exists.
func VirtualLoopbackIfindex(ifName string, unitNum int) int {
	h := fnv.New32a()
	_, _ = h.Write([]byte(fmt.Sprintf("%s.%d", ifName, unitNum)))
	return virtualLoopbackIfindexBase + int(h.Sum32()%virtualLoopbackIfindexSpan)
}

func allocVirtualLoopbackIfindex(ifName string, unitNum int, used map[int]struct{}) int {
	start := VirtualLoopbackIfindex(ifName, unitNum)
	for offset := 0; offset < virtualLoopbackIfindexSpan; offset++ {
		candidate := virtualLoopbackIfindexBase + ((start - virtualLoopbackIfindexBase + offset) % virtualLoopbackIfindexSpan)
		if _, exists := used[candidate]; exists {
			continue
		}
		used[candidate] = struct{}{}
		return candidate
	}
	return start
}

func virtualLoopbackMAC(ifindex int) string {
	return fmt.Sprintf("02:4c:54:%02x:%02x:%02x",
		(ifindex>>16)&0xff, (ifindex>>8)&0xff, ifindex&0xff)
}

// populateLoopbackPairSnapshotFields wires `PeerIfindex`, `PeerInterface`,
// collision-free synthetic positive `Ifindex`, `LogicalOnly`, configured MTU,
// and deterministic virtual MACs onto paired `lt-*` rows (#19587).
func populateLoopbackPairSnapshotFields(cfg *config.Config, out []InterfaceSnapshot) {
	if cfg == nil || len(out) == 0 {
		return
	}
	used := make(map[int]struct{}, len(out)*2)
	rowByName := make(map[string]int, len(out))
	for i := range out {
		if out[i].Ifindex > 0 {
			used[out[i].Ifindex] = struct{}{}
		}
		if out[i].ParentIfindex > 0 {
			used[out[i].ParentIfindex] = struct{}{}
		}
		if out[i].IsUnit {
			rowByName[out[i].Name] = i
		} else if config.IsLogicalTunnelInterface(out[i].Name) {
			out[i].LogicalOnly = true
			out[i].ParentIfindex = 0
			out[i].ParentLinuxName = ""
			up := !out[i].AdminDisabled
			out[i].LinkUp = &up
		}
	}
	// Pass 1: ensure every paired `lt-*` unit row has a collision-free positive
	// synthetic ifindex, MAC, configured MTU, and active link state.
	for ifName, iface := range cfg.Interfaces.Interfaces {
		if iface == nil || !config.IsLogicalTunnelInterface(ifName) {
			continue
		}
		for uNum, unit := range iface.Units {
			if unit == nil || !unit.HasPeerUnit {
				continue
			}
			unitName := fmt.Sprintf("%s.%d", ifName, uNum)
			idx, ok := rowByName[unitName]
			if !ok {
				continue
			}
			if out[idx].Ifindex <= 0 {
				out[idx].Ifindex = allocVirtualLoopbackIfindex(ifName, uNum, used)
			}
			out[idx].LogicalOnly = true
			out[idx].ParentIfindex = 0
			out[idx].ParentLinuxName = ""
			if out[idx].HardwareAddr == "" {
				out[idx].HardwareAddr = virtualLoopbackMAC(out[idx].Ifindex)
			}
			switch {
			case unit.MTU > 0:
				out[idx].MTU = unit.MTU
			case iface.MTU > 0:
				out[idx].MTU = iface.MTU
			case out[idx].MTU <= 0:
				out[idx].MTU = 1500
			}
			up := !out[idx].AdminDisabled
			out[idx].LinkUp = &up
		}
	}
	// Pass 2: link reciprocal peer identities.
	for ifName, iface := range cfg.Interfaces.Interfaces {
		if iface == nil || !config.IsLogicalTunnelInterface(ifName) {
			continue
		}
		for uNum, unit := range iface.Units {
			if unit == nil || !unit.HasPeerUnit || unit.PeerUnit == uNum {
				continue
			}
			peer := iface.Units[unit.PeerUnit]
			if peer == nil || !peer.HasPeerUnit || peer.PeerUnit != uNum {
				continue
			}
			unitName := fmt.Sprintf("%s.%d", ifName, uNum)
			peerName := fmt.Sprintf("%s.%d", ifName, unit.PeerUnit)
			idx, ok := rowByName[unitName]
			peerIdx, peerOk := rowByName[peerName]
			if !ok || !peerOk {
				continue
			}
			out[idx].PeerInterface = peerName
			out[idx].PeerIfindex = out[peerIdx].Ifindex
		}
	}
}
