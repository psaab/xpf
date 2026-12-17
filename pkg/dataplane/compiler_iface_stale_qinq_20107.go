package dataplane

import (
	"log/slog"
	"net"
	"strings"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/networkd"
	"github.com/vishvananda/netlink"
)

// isHashedQinQName20107 reports whether name carries the deterministic xpf
// hashed QinQ prefix "q<4 lowercase hex>." produced by QinQOuterCarrierName /
// QinQSubInterfaceName when the natural spelling exceeds IFNAMSIZ-1 (#20107).
func isHashedQinQName20107(name string) bool {
	if len(name) < 7 || name[0] != 'q' || name[5] != '.' {
		return false
	}
	for i := 1; i <= 4; i++ {
		c := name[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// buildFlexibleTaggingParents20107 returns the set of Linux parent device names
// currently configured with flexible-vlan-tagging (including resolved RETH
// physical members) so stale-VLAN teardown can recognize double-802.1Q QinQ
// links owned by those parents (#20107).
func buildFlexibleTaggingParents20107(cfg *config.Config) map[string]bool {
	if cfg == nil || len(cfg.Interfaces.Interfaces) == 0 {
		return nil
	}
	rethToPhys := cfg.RethToPhysical()
	out := make(map[string]bool)
	for ifName, ifc := range cfg.Interfaces.Interfaces {
		if ifc == nil {
			continue
		}
		if ifc.FlexibleVlanTagging {
			out[config.LinuxIfName(ifName)] = true
			if phys, ok := rethToPhys[ifName]; ok && phys != "" {
				out[config.LinuxIfName(phys)] = true
			}
		}
	}
	return out
}

// filterRemainingIfaces20107 removes interfaces already deleted in Pass 1 so
// Pass 2's hasLocalStackedChild checks reflect the post-Pass-1 kernel graph.
func filterRemainingIfaces20107(allIfaces []net.Interface, deleted map[int]bool) []net.Interface {
	if len(deleted) == 0 {
		return allIfaces
	}
	out := make([]net.Interface, 0, len(allIfaces)-len(deleted))
	for _, ifc := range allIfaces {
		if deleted[ifc.Index] {
			continue
		}
		out = append(out, ifc)
	}
	return out
}

// sweepStaleStackedQinQInnerChildren20107 runs Pass 1 of two-pass stale VLAN
// teardown (#20107/#20120): it deletes unconfigured, xpf-proven stacked QinQ
// inner 802.1Q children (resolving both natural "<phys>.<outer>.<inner>" and
// hashed "q<4hex>.<outer>.<inner>" links via ParentIndex -> outer -> physical),
// returning:
//   - deleted: set of inner ifindexes successfully removed (so Pass 2 skips
//     them and hasLocalStackedChild no longer treats them as live children),
//   - emptiedOuters: set of outer carrier ifindexes whose xpf-proven inner
//     children were removed in Pass 1 (allowing Pass 2 to tear down the now-
//     childless 802.1ad outer carrier on full QinQ teardown while leaving
//     unrelated operator-created 802.1ad links untouched).
func sweepStaleStackedQinQInnerChildren20107(
	allIfaces []net.Interface,
	result *CompileResult,
	configured map[string]bool,
	seen map[string]bool,
	daemonOwned map[string]bool,
	protectedParents map[string]bool,
	flexibleParents map[string]bool,
	leaveAloneUnmapped bool,
	mappedLinuxNames map[string]bool,
	externalNetwork networkd.ExternalMatchSet,
) (deleted map[int]bool, emptiedOuters map[int]bool) {
	if result == nil || len(allIfaces) == 0 {
		return nil, nil
	}
	for _, iface := range allIfaces {
		name := iface.Name
		if name == "lo" || seen[name] || daemonOwned[name] || result.ensuredVLANIfindexes[iface.Index] {
			continue
		}
		firstDot := strings.IndexByte(name, '.')
		lastDot := strings.LastIndexByte(name, '.')
		if firstDot <= 0 || lastDot <= firstDot {
			continue
		}
		prefix := name[:firstDot]
		if protectedParents[name] || isProtectedVLANParent(prefix, protectedParents) || isProtectedVLANParent(name[:lastDot], protectedParents) {
			continue
		}
		hashed := isHashedQinQName20107(name)
		if leaveAloneUnmapped && !hashed {
			inScope := configured[prefix] || mappedLinuxNames[prefix] ||
				configured[name[:lastDot]] || mappedLinuxNames[name[:lastDot]]
			if !inScope {
				continue
			}
		}

		nl, err := result.cachedLinkByIndex(iface.Index)
		if err != nil || vlanDelegationDefect(nl) != "" {
			continue
		}
		innerVlan, ok := nl.(*netlink.Vlan)
		if !ok || innerVlan == nil || innerVlan.Attrs() == nil || innerVlan.Attrs().Name != name {
			continue
		}
		if innerVlan.VlanProtocol != netlink.VLAN_PROTOCOL_UNKNOWN && innerVlan.VlanProtocol != netlink.VLAN_PROTOCOL_8021Q {
			continue
		}
		if innerVlan.VlanId < 1 || innerVlan.VlanId > 4094 || innerVlan.Attrs().ParentIndex <= 0 {
			continue
		}

		outerIdx := innerVlan.Attrs().ParentIndex
		outerLink, err := result.cachedLinkByIndex(outerIdx)
		if err != nil || vlanDelegationDefect(outerLink) != "" {
			continue
		}
		outerVlan, ok := outerLink.(*netlink.Vlan)
		if !ok || outerVlan == nil || outerVlan.Attrs() == nil {
			continue
		}
		if outerVlan.VlanId < 1 || outerVlan.VlanId > 4094 || outerVlan.Attrs().ParentIndex <= 0 {
			continue
		}

		physLink, err := result.cachedLinkByIndex(outerVlan.Attrs().ParentIndex)
		if err != nil || physLink == nil || physLink.Attrs() == nil {
			continue
		}
		if _, physIsVLAN := physLink.(*netlink.Vlan); physIsVLAN {
			continue
		}
		physName := physLink.Attrs().Name
		if isProtectedVLANParent(physName, protectedParents) || protectedParents[outerVlan.Attrs().Name] {
			continue
		}

		// Verify strict xpf stacked QinQ provenance: exact outer carrier name
		// and exact inner stacked name derived from (physName, outerVID, innerVID).
		if outerVlan.Attrs().Name != config.QinQOuterCarrierName(physName, outerVlan.VlanId) {
			continue
		}
		if name != config.QinQSubInterfaceName(physName, outerVlan.VlanId, innerVlan.VlanId) {
			continue
		}

		// Preserve operator-created non-hashed 802.1Q-over-802.1Q stacked links
		// on non-flexible-vlan-tagging parents (#19454 invariant); tear down any
		// inner child backed by an 802.1ad outer carrier, any hashed xpf name,
		// or any flexible-vlan-tagging parent.
		if outerVlan.VlanProtocol != netlink.VLAN_PROTOCOL_8021AD && !hashed && !flexibleParents[physName] {
			continue
		}

		physMAC := physLink.Attrs().HardwareAddr.String()
		physExternal := externalNetwork.MatchesForApplyWithPermMAC(physName, physMAC, linkPermMAC(physLink))
		physOwned := configured[physName] ||
			(!physExternal && (!leaveAloneUnmapped || mappedLinuxNames[physName]))
		if !physOwned {
			continue
		}
		if externalNetwork.MatchesChildByNameWithPermMAC(name, physName, iface.HardwareAddr.String(), linkPermMAC(nl)) {
			continue
		}
		if hasLocalStackedChild(iface.Index, allIfaces, result, configured, leaveAloneUnmapped, mappedLinuxNames) {
			continue
		}

		if err := linkDelete(nl); err == nil {
			result.markHostMutated("deleted stale QinQ sub-interface")
			delete(result.linkCache, name)
			delete(result.linkIdxMap, iface.Index)
			delete(result.ifCache, name)
			if deleted == nil {
				deleted = make(map[int]bool)
			}
			deleted[iface.Index] = true
			if emptiedOuters == nil {
				emptiedOuters = make(map[int]bool)
			}
			emptiedOuters[outerIdx] = true
			slog.Info("deleted stale stacked QinQ sub-interface",
				"name", name, "outer", outerVlan.Attrs().Name, "parent", physName,
				"outer_vid", outerVlan.VlanId, "inner_vid", innerVlan.VlanId)
		} else if isStaleVLANLinkNotFound(err) {
			delete(result.linkCache, name)
			delete(result.linkIdxMap, iface.Index)
			delete(result.ifCache, name)
			if deleted == nil {
				deleted = make(map[int]bool)
			}
			deleted[iface.Index] = true
			if emptiedOuters == nil {
				emptiedOuters = make(map[int]bool)
			}
			emptiedOuters[outerIdx] = true
		} else {
			slog.Warn("failed to delete stale stacked QinQ sub-interface; stripping addresses and bringing down",
				"name", name, "parent", physName, "err", err)
			addrs, listErr := addrListSeam(nl, netlink.FAMILY_ALL)
			if listErr == nil {
				for i := range addrs {
					if addrs[i].IP.IsLinkLocalUnicast() || addrs[i].IP.IsLinkLocalMulticast() {
						continue
					}
					if delErr := addrDelSeam(nl, &addrs[i]); delErr == nil {
						result.markHostMutated("removed address from stale QinQ sub-interface")
					}
				}
			}
			if downErr := vlanLinkSetDownSeam(nl); downErr == nil {
				result.markHostMutated("brought down stale QinQ sub-interface")
			}
			seen[name] = true
			result.ManagedInterfaces = append(result.ManagedInterfaces, networkd.InterfaceConfig{
				Name:    name,
				Disable: true,
			})
		}
	}
	return deleted, emptiedOuters
}
