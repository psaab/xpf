package dataplane

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/networkd"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// buildProtectedVLANParents returns the set of Linux interface names whose
// unconfigured VLAN children must never be deleted or stripped by
// stripUnmanagedInterfaces (#19454). It covers daemon-owned devices (VRFs,
// tunnels, bridges, fabric overlays, and the #1922 protected lifeline set),
// system management-interface, and cluster control/heartbeat/fabric parents.
func buildProtectedVLANParents(cfg *config.Config, daemonOwned map[string]bool) map[string]bool {
	protected := make(map[string]bool, len(daemonOwned))
	addName := func(raw string) {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return
		}
		protected[config.LinuxIfName(raw)] = true
	}
	addRole := func(raw string) {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return
		}
		addName(raw)
		if cfg != nil {
			if netdev := config.LogicalUnitDeviceKeyForRef(cfg, raw); netdev != "" {
				protected[netdev] = true
			}
		}
	}
	for name := range daemonOwned {
		addName(name)
	}
	if cfg == nil {
		return protected
	}
	if cfg.System.ManagementInterface != "" {
		addRole(cfg.System.ManagementInterface)
	}
	if cc := cfg.Chassis.Cluster; cc != nil {
		addRole(cc.ControlInterface)
		addRole(cc.FabricInterface)
		addRole(cc.Fabric1Interface)
	}
	for ifName, ifc := range cfg.Interfaces.Interfaces {
		if ifc == nil {
			continue
		}
		if len(ifc.FabricMembers) > 0 {
			addName(ifName)
			for _, member := range ifc.FabricMembers {
				addRole(member)
			}
		}
		if ifc.LocalFabricMember != "" {
			addName(ifName)
			addRole(ifc.LocalFabricMember)
		}
	}
	return protected
}

func isProtectedVLANParent(parentName string, protectedParents map[string]bool) bool {
	if parentName == "" {
		return false
	}
	return protectedParents[parentName] || config.IsManagementIfName(parentName)
}

func isStaleVLANLinkNotFound(err error) bool {
	if err == nil {
		return false
	}
	var notFound netlink.LinkNotFoundError
	return errors.As(err, &notFound) || errors.Is(err, unix.ENODEV) || errors.Is(err, unix.ENOENT)
}

// hasLocalStackedChild reports whether any other local interface in allIfaces
// delegates to parentIdx (e.g. a stacked QinQ inner VLAN or IPVLAN/MACVLAN on
// top of an outer 802.1Q VLAN). Deleting parentIdx would make the kernel
// cascade-destroy that child. Under leaveAloneUnmapped, uncached non-managed /
// non-mapped links are skipped to preserve zero netlink syscalls on unmapped
// host NICs.
func hasLocalStackedChild(
	parentIdx int,
	allIfaces []net.Interface,
	result *CompileResult,
	configured map[string]bool,
	leaveAloneUnmapped bool,
	mappedLinuxNames map[string]bool,
) bool {
	if parentIdx <= 0 || result == nil {
		return false
	}
	for _, other := range allIfaces {
		if other.Index == parentIdx {
			continue
		}
		if leaveAloneUnmapped {
			if _, cached := result.linkIdxMap[other.Index]; !cached {
				otherName := other.Name
				firstDot := strings.IndexByte(otherName, '.')
				if firstDot <= 0 {
					continue
				}
				prefix := otherName[:firstDot]
				lastDot := strings.LastIndexByte(otherName, '.')
				inScope := configured[prefix] || mappedLinuxNames[prefix] ||
					(lastDot > firstDot && (configured[otherName[:lastDot]] || mappedLinuxNames[otherName[:lastDot]]))
				if !inScope {
					continue
				}
			}
		}
		otherLink, err := result.cachedLinkByIndex(other.Index)
		if err != nil || otherLink == nil || otherLink.Attrs() == nil {
			continue
		}
		if otherLink.Attrs().NetNsID == netnsIDLocal && otherLink.Attrs().ParentIndex == parentIdx {
			return true
		}
	}
	return false
}

// handleDottedUnmanagedCandidate evaluates an unconfigured dotted interface in
// stripUnmanagedInterfaces (#19454).
//
// It returns handled=true when the caller must skip the normal unmanaged path
// for this interface — either because it was ensured by programZoneMaps
// (including lenient-loaded #14574 units whose parent omitted vlan-tagging),
// because it was deleted (or stripped/downed on LinkDel failure) as a stale
// xpf-created 802.1Q VLAN child, or because it is a protected, externally
// matched, stacked-parent, or non-xpf dotted child that must stay untouched.
//
// It returns handled=false when the dotted interface is unrelated to any
// managed/owned parent, letting stripUnmanagedInterfaces apply its normal
// leave-alone / external-match / unmanaged logic.
func handleDottedUnmanagedCandidate(
	iface net.Interface,
	allIfaces []net.Interface,
	result *CompileResult,
	configured map[string]bool,
	seen map[string]bool,
	protectedParents map[string]bool,
	flexibleParents map[string]bool,
	emptiedQinQOuters map[int]bool,
	leaveAloneUnmapped bool,
	mappedLinuxNames map[string]bool,
	externalNetwork networkd.ExternalMatchSet,
) bool {
	// Never delete or strip a VLAN sub-interface that programZoneMaps just
	// created or adopted in this apply (e.g., lenient-loaded #14574 unit with
	// vlan-id set on a parent without vlan-tagging).
	if result != nil && result.ensuredVLANIfindexes[iface.Index] {
		return true
	}

	name := iface.Name
	firstDot := strings.IndexByte(name, '.')
	if firstDot <= 0 {
		return false
	}
	prefix := name[:firstDot]
	lastDot := strings.LastIndexByte(name, '.')

	// Never touch protected dotted links (e.g., a dotted control-interface) or
	// children of protected parents (fxp*, em*, fab*, lifeline, heartbeat,
	// fabric members), even on an empty or rolled-back config.
	if protectedParents[name] || isProtectedVLANParent(prefix, protectedParents) {
		return true
	}
	if lastDot > firstDot && isProtectedVLANParent(name[:lastDot], protectedParents) {
		return true
	}

	managedPrefix := configured[prefix] || (lastDot > firstDot && configured[name[:lastDot]])
	mappedPrefix := leaveAloneUnmapped &&
		(mappedLinuxNames[prefix] || (lastDot > firstDot && mappedLinuxNames[name[:lastDot]]))

	hashedQinQ := isHashedQinQName20107(name)
	// Under device-map leave-alone, keep genuinely unmapped host NICs and
	// their VLANs invisible with zero netlink syscalls (#1956). Hashed xpf
	// QinQ carrier names ("q<4hex>.<outer>") are still inspected so long-parent
	// QinQ carriers tear down cleanly once childless (#20107).
	if leaveAloneUnmapped && !managedPrefix && !mappedPrefix && !hashedQinQ {
		return false
	}

	if result == nil {
		return managedPrefix
	}
	nl, err := result.cachedLinkByIndex(iface.Index)
	if err != nil {
		return managedPrefix
	}

	// Verify strict xpf 802.1Q VLAN provenance (matching ensureVLANSubInterface
	// and vlan_provenance_6916.go): local netns, *netlink.Vlan, non-renamed
	// name match, 802.1Q (not 802.1ad QinQ S-tag), valid VID, non-VLAN parent
	// link, and exact "<parent>.<vid>" name.
	if vlanDelegationDefect(nl) != "" {
		return managedPrefix
	}
	vlan, ok := nl.(*netlink.Vlan)
	if !ok || vlan == nil || vlan.Attrs() == nil || vlan.Attrs().Name != name {
		return managedPrefix
	}
	is8021AD := vlan.VlanProtocol == netlink.VLAN_PROTOCOL_8021AD
	if !is8021AD && vlan.VlanProtocol != netlink.VLAN_PROTOCOL_UNKNOWN && vlan.VlanProtocol != netlink.VLAN_PROTOCOL_8021Q {
		return managedPrefix
	}
	if vlan.VlanId < 1 || vlan.VlanId > 4094 || vlan.Attrs().ParentIndex <= 0 {
		return managedPrefix
	}

	parentLink, err := result.cachedLinkByIndex(vlan.Attrs().ParentIndex)
	if err != nil || parentLink == nil || parentLink.Attrs() == nil {
		return managedPrefix
	}
	// Never delete stacked QinQ inner VLANs here; xpf-proven inner children
	// are already swept in Pass 1 (sweepStaleStackedQinQInnerChildren20107)
	// while non-xpf stacked children remain untouched (#19454).
	if _, parentIsVLAN := parentLink.(*netlink.Vlan); parentIsVLAN {
		return managedPrefix || configured[parentLink.Attrs().Name]
	}

	parentName := parentLink.Attrs().Name
	if isProtectedVLANParent(parentName, protectedParents) {
		return true
	}
	if is8021AD {
		// #19454 vs #20107: preserve foreign/operator-created 802.1ad links on
		// unrelated parents, but tear down xpf-proven childless 802.1ad QinQ
		// carriers (whose inner children were just swept in Pass 1, or whose
		// parent uses flexible-vlan-tagging, or whose name is xpf's hashed
		// q<4hex>.<outer> carrier format).
		if !emptiedQinQOuters[iface.Index] && !flexibleParents[parentName] && !hashedQinQ {
			return managedPrefix
		}
		if name != config.QinQOuterCarrierName(parentName, vlan.VlanId) {
			return managedPrefix
		}
	} else if name != fmt.Sprintf("%s.%d", parentName, vlan.VlanId) &&
		(!hashedQinQ || name != config.QinQOuterCarrierName(parentName, vlan.VlanId)) {
		return managedPrefix
	}

	parentMAC := parentLink.Attrs().HardwareAddr.String()
	parentExternal := externalNetwork.MatchesForApply(parentName, parentMAC)
	parentOwned := configured[parentName] ||
		(!parentExternal && (!leaveAloneUnmapped || mappedLinuxNames[parentName]))
	if !parentOwned {
		if parentExternal {
			return true
		}
		return managedPrefix
	}

	// Honor external .network rules that specifically match this VLAN child
	// by Name= (e.g., Name=ge-0-0-1.999, with or without MACAddress=/Type=/
	// Driver=) while ignoring inherited parent-MAC-only rules (#12135 parity).
	mac := iface.HardwareAddr.String()
	if externalNetwork.MatchesChildByName(name, parentName, mac) {
		slog.Debug("leaving externally managed VLAN sub-interface untouched",
			"name", name, "parent", parentName, "vlan_id", vlan.VlanId)
		return true
	}

	// Do not delete an outer 802.1Q VLAN if another local link (e.g., a
	// stacked QinQ inner VLAN or IPVLAN/MACVLAN overlay) delegates to it,
	// since kernel LinkDel cascades deletion to stacked children.
	if hasLocalStackedChild(iface.Index, allIfaces, result, configured, leaveAloneUnmapped, mappedLinuxNames) {
		slog.Info("preserving stale VLAN sub-interface with stacked child",
			"name", name, "parent", parentName, "vlan_id", vlan.VlanId)
		return true
	}

	if err := linkDelete(nl); err == nil {
		result.markHostMutated("deleted stale VLAN sub-interface")
		delete(result.linkCache, name)
		delete(result.linkIdxMap, iface.Index)
		delete(result.ifCache, name)
		slog.Info("deleted stale VLAN sub-interface",
			"name", name, "parent", parentName, "vlan_id", vlan.VlanId)
		return true
	} else if isStaleVLANLinkNotFound(err) {
		delete(result.linkCache, name)
		delete(result.linkIdxMap, iface.Index)
		delete(result.ifCache, name)
		slog.Debug("stale VLAN sub-interface already absent",
			"name", name, "parent", parentName, "vlan_id", vlan.VlanId)
		return true
	} else {
		slog.Warn("failed to delete stale VLAN sub-interface; stripping addresses and bringing down",
			"name", name, "parent", parentName, "vlan_id", vlan.VlanId, "err", err)
	}

	// Fallback when LinkDel fails (e.g., EBUSY/transient error): flush all
	// non-link-local addresses, bring the link down, and emit Disable:true
	// (with MACAddress:"" and Unmanaged:false) so networkd writes
	// ActivationPolicy=always-down without a .link file and without being
	// bypassed by a parent-MAC-only or Name=* external rule.
	addrs, listErr := addrListSeam(nl, netlink.FAMILY_ALL)
	if listErr != nil {
		slog.Warn("failed to list addresses on stale VLAN sub-interface",
			"name", name, "err", listErr)
	} else {
		for i := range addrs {
			if addrs[i].IP.IsLinkLocalUnicast() || addrs[i].IP.IsLinkLocalMulticast() {
				continue
			}
			if delErr := addrDelSeam(nl, &addrs[i]); delErr != nil {
				slog.Warn("failed to remove address from stale VLAN sub-interface",
					"addr", addrs[i].IPNet, "name", name, "err", delErr)
			} else {
				result.markHostMutated("reconciled stale VLAN sub-interface addresses")
				slog.Info("removed address from stale VLAN sub-interface",
					"addr", addrs[i].IPNet, "name", name)
			}
		}
	}
	if downErr := vlanLinkSetDownSeam(nl); downErr != nil {
		slog.Warn("failed to bring down stale VLAN sub-interface",
			"name", name, "err", downErr)
	} else {
		result.markHostMutated("brought down stale VLAN sub-interface")
		slog.Info("brought down stale VLAN sub-interface", "name", name)
	}
	seen[name] = true
	result.ManagedInterfaces = append(result.ManagedInterfaces, networkd.InterfaceConfig{
		Name:    name,
		Disable: true,
	})
	return true
}
