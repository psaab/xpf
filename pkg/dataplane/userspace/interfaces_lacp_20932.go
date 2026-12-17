package userspace

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/psaab/xpf/pkg/config"
)

// userspaceRXQueueCountFn is the sysfs queue-count seam; snapshot tests
// fixture it so no host /sys state leaks into a hermetic build.
var userspaceRXQueueCountFn = userspaceRXQueueCount

func userspaceRXQueueCount(linuxName string) int {
	if linuxName == "" {
		return 0
	}
	entries, err := os.ReadDir(filepath.Join("/sys/class/net", linuxName, "queues"))
	if err != nil {
		return 0
	}
	count := 0
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		if name := entry.Name(); len(name) > 3 && name[:3] == "rx-" {
			count++
		}
	}
	return count
}

// aeSnapshotLAGParent20932 returns the canonical ae<N> LAG parent name for an
// enabled local physical member interface whose ae* parent exists and is not
// administratively disabled (#20932). Non-ae* parents (fxp*, fab*, reth*, etc.)
// and remote cluster-peer members return "" so AF_XDP never binds foreign or
// disabled devices.
func aeSnapshotLAGParent20932(cfg *config.Config, iface *config.InterfaceConfig) string {
	if cfg == nil || iface == nil || iface.Disable || !config.IsAEInterfaceName(iface.LAGParent) {
		return ""
	}
	parent := cfg.Interfaces.Interfaces[iface.LAGParent]
	if parent == nil || parent.Disable {
		return ""
	}
	if cfg.Chassis.Cluster != nil {
		slot := config.InterfaceSlot(iface.Name)
		if slot >= 0 && config.SlotToNodeID(slot) != cfg.Chassis.Cluster.NodeID {
			return ""
		}
	}
	return iface.LAGParent
}

// aeHasBridgeDomainMembership20932 reports whether aeName (or any of its units)
// participates in at least one bridge domain in snapshot (#20932).
func aeHasBridgeDomainMembership20932(snapshot *ConfigSnapshot, aeName string) bool {
	if snapshot == nil || !config.IsAEInterfaceName(aeName) {
		return false
	}
	prefix := aeName + "."
	for _, bd := range snapshot.BridgeDomains {
		for _, m := range bd.Members {
			if m.Name == aeName || strings.HasPrefix(m.Name, prefix) ||
				m.ParentLinuxName == aeName || m.LinuxName == aeName ||
				strings.HasPrefix(m.LinuxName, prefix) {
				return true
			}
		}
	}
	return false
}

// aeHasActiveUserspaceBinding20932 reports whether aeName is actively zoned
// (on its base or any non-disabled logical unit) or referenced as a bridge-
// domain member in snapshot, requiring AF_XDP bindings on its physical member
// NICs (#20932).
func aeHasActiveUserspaceBinding20932(snapshot *ConfigSnapshot, aeName string) bool {
	if snapshot == nil || !config.IsAEInterfaceName(aeName) {
		return false
	}
	prefix := aeName + "."
	for _, iface := range snapshot.Interfaces {
		if iface.AdminDisabled {
			continue
		}
		if iface.Name == aeName || strings.HasPrefix(iface.Name, prefix) {
			if iface.Zone != "" && !userspaceSkipsIngressInterface(iface) {
				return true
			}
		}
	}
	return aeHasBridgeDomainMembership20932(snapshot, aeName)
}

func appendAEMemberBoundNetdevs20932(
	snapshot *ConfigSnapshot,
	refused userspaceRefusedNetdevs,
	add func(string),
) {
	if snapshot == nil {
		return
	}
	for _, iface := range snapshot.Interfaces {
		if iface.IsUnit || iface.AdminDisabled || iface.LAGParent == "" {
			continue
		}
		if !aeHasActiveUserspaceBinding20932(snapshot, iface.LAGParent) {
			continue
		}
		if iface.LinuxName == "" || refused.refusesNetdev(iface.LinuxName, iface.Ifindex) {
			continue
		}
		add(iface.LinuxName)
	}
}

func appendAEMemberIngressIfindexes20932(
	snapshot *ConfigSnapshot,
	refused userspaceRefusedNetdevs,
	seen map[uint32]bool,
	out []uint32,
) []uint32 {
	if snapshot == nil {
		return out
	}
	for _, iface := range snapshot.Interfaces {
		if iface.IsUnit || iface.AdminDisabled || iface.LAGParent == "" {
			continue
		}
		if !aeHasActiveUserspaceBinding20932(snapshot, iface.LAGParent) {
			continue
		}
		if iface.Ifindex <= 0 || refused.refusesNetdev(iface.LinuxName, iface.Ifindex) {
			continue
		}
		key := uint32(iface.Ifindex)
		if !seen[key] {
			seen[key] = true
			out = append(out, key)
		}
	}
	return out
}

// appendAEMemberBridgeDomainIfindexes20932 propagates the parent ae* bridge-
// domain membership flag onto every enabled, non-refused physical member NIC
// so `userspace_ingress_ifaces` marks physical LAG members with
// `userspaceIngressIfaceFlagBridgeDomain` (#20932).
func appendAEMemberBridgeDomainIfindexes20932(
	snapshot *ConfigSnapshot,
	refused userspaceRefusedNetdevs,
	out map[uint32]struct{},
) {
	if snapshot == nil || len(snapshot.BridgeDomains) == 0 {
		return
	}
	for _, iface := range snapshot.Interfaces {
		if iface.IsUnit || iface.AdminDisabled || iface.LAGParent == "" {
			continue
		}
		if !aeHasBridgeDomainMembership20932(snapshot, iface.LAGParent) {
			continue
		}
		if iface.Ifindex <= 0 || refused.refusesNetdev(iface.LinuxName, iface.Ifindex) {
			continue
		}
		out[uint32(iface.Ifindex)] = struct{}{}
	}
}

// propagateAEMemberIngressDomains20932 propagates each parent ae*'s untagged,
// per-VLAN, and unambiguous native-VLAN RoutingDomain entries onto its managed
// physical member ifindexes through `put`, preserving fail-closed conflict
// detection when two units claim conflicting domains for the same VLAN (#20932).
func propagateAEMemberIngressDomains20932(
	snapshot *ConfigSnapshot,
	ingress map[uint32]struct{},
	nativeVLANByParent map[int]int,
	ambiguousNativeParents map[int]struct{},
	put func(userspaceIngressDomainKey, uint32),
) {
	if snapshot == nil {
		return
	}
	membersByAE := make(map[string][]uint32)
	for _, iface := range snapshot.Interfaces {
		if iface.IsUnit || iface.AdminDisabled || iface.LAGParent == "" || iface.Ifindex <= 0 {
			continue
		}
		memberIdx := uint32(iface.Ifindex)
		if _, managed := ingress[memberIdx]; !managed {
			continue
		}
		membersByAE[iface.LAGParent] = append(membersByAE[iface.LAGParent], memberIdx)
	}
	if len(membersByAE) == 0 {
		return
	}

	// Build native-VLAN lookup by aeName so tagged units on aeX can also resolve
	// unambiguous native-VLAN untagged ownership even when ParentIfindex == 0 in
	// unit-test fixtures or before kernel bond realization.
	aeNativeVLAN := make(map[string]int, len(membersByAE))
	aeAmbiguousNative := make(map[string]bool, len(membersByAE))
	for _, iface := range snapshot.Interfaces {
		if iface.IsUnit || iface.AdminDisabled {
			continue
		}
		if _, ok := membersByAE[iface.Name]; !ok {
			continue
		}
		if iface.Ifindex > 0 {
			if vid, ok := nativeVLANByParent[iface.Ifindex]; ok {
				aeNativeVLAN[iface.Name] = vid
			}
			if _, amb := ambiguousNativeParents[iface.Ifindex]; amb {
				aeAmbiguousNative[iface.Name] = true
			}
		} else if iface.NativeVLANID > 0 && iface.NativeVLANID <= 4094 {
			aeNativeVLAN[iface.Name] = iface.NativeVLANID
		}
	}

	for _, iface := range snapshot.Interfaces {
		if iface.AdminDisabled {
			continue
		}
		aeName := iface.Name
		if iface.IsUnit {
			if dot := strings.IndexByte(iface.Name, '.'); dot > 0 {
				aeName = iface.Name[:dot]
			}
		}
		members, ok := membersByAE[aeName]
		if !ok {
			continue
		}
		if iface.VLANID > 0 && iface.VLANID <= 4094 {
			for _, m := range members {
				put(userspaceIngressDomainKey{Ifindex: m, VLANID: uint16(iface.VLANID)}, iface.RoutingDomain)
				if aeNativeVLAN[aeName] == iface.VLANID && !aeAmbiguousNative[aeName] {
					put(userspaceIngressDomainKey{Ifindex: m, VLANID: userspaceIngressDomainUntaggedVLANID}, iface.RoutingDomain)
				}
			}
			continue
		}
		if !iface.IsUnit && iface.NativeVLANID > 0 {
			continue
		}
		for _, m := range members {
			put(userspaceIngressDomainKey{Ifindex: m, VLANID: userspaceIngressDomainUntaggedVLANID}, iface.RoutingDomain)
		}
	}
}

func writeAEMemberPlanKey20932(
	b *strings.Builder,
	snapshot *ConfigSnapshot,
	refused userspaceRefusedNetdevs,
) {
	if snapshot == nil {
		return
	}
	for _, iface := range snapshot.Interfaces {
		if iface.IsUnit || iface.AdminDisabled || iface.LAGParent == "" {
			continue
		}
		if !aeHasActiveUserspaceBinding20932(snapshot, iface.LAGParent) {
			continue
		}
		if iface.LinuxName == "" || iface.Ifindex <= 0 || refused.refusesNetdev(iface.LinuxName, iface.Ifindex) {
			continue
		}
		rx := planKeyEffectiveRXQueues(iface.RXQueues, iface.LinuxName)
		if rx < 1 {
			rx = 1
		}
		fmt.Fprintf(b, "ae_member=%s/%s/%d/%d;", iface.LAGParent, iface.LinuxName, iface.Ifindex, rx)
	}
}
