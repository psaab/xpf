package userspace

import (
	"net"
	"strings"

	"github.com/psaab/xpf/pkg/config"
	"github.com/vishvananda/netlink"
)

// isManagementVRFInterface reports whether iface belongs to the daemon's
// implicit management VRF (vrf-mgmt, kernel table 999) rather than the default
// transit table inet.0/inet6.0 (#19308). Matches the #7515 SSOT
// (config.IsManagementIfName: fxp*, fab*, em*) on either the configured or
// Linux device name, or an explicit reserved ManagementVRFInstanceName stamp.
func isManagementVRFInterface(iface InterfaceSnapshot) bool {
	return config.IsManagementIfName(iface.Name) ||
		(iface.LinuxName != "" && config.IsManagementIfName(iface.LinuxName)) ||
		iface.RoutingInstance == config.ManagementVRFInstanceName
}

// isFabricOverlayInterface reports whether iface is a fab* IPVLAN overlay row.
// Unlike fxp*/em* (never XDP-shimmed), a fab* overlay sits atop an XDP-shimmed
// physical parent (fab.ParentIfindex, #18212), so the shim still needs fab*'s
// local addresses under the isolated management-VRF domain (999) to pass
// peer-sync and fabric control packets to the kernel without polluting Domain 0.
func isFabricOverlayInterface(iface InterfaceSnapshot) bool {
	return strings.HasPrefix(iface.Name, "fab") || strings.HasPrefix(iface.LinuxName, "fab")
}

// managementVRFRoutingForName returns the reserved management-VRF instance name
// and kernel table/domain ID when name or linuxName is in the management class.
func managementVRFRoutingForName(name, linuxName string) (string, uint32, bool) {
	if config.IsManagementIfName(name) || (linuxName != "" && config.IsManagementIfName(linuxName)) {
		return config.ManagementVRFInstanceName, uint32(config.ManagementVRFTableID), true
	}
	return "", 0, false
}

// fabricParentIfindexes returns the set of physical parent ifindexes actively
// carrying a fab* overlay in snapshot.Fabrics (#19308).
func fabricParentIfindexes(snapshot *ConfigSnapshot) map[int]struct{} {
	if snapshot == nil || len(snapshot.Fabrics) == 0 {
		return nil
	}
	var out map[int]struct{}
	for _, fab := range snapshot.Fabrics {
		if fab.ParentIfindex > 0 && fab.OverlayIfindex > 0 {
			if out == nil {
				out = make(map[int]struct{}, len(snapshot.Fabrics))
			}
			out[fab.ParentIfindex] = struct{}{}
		}
	}
	return out
}

// isUnclaimedFabricParentRow reports whether iface is an unzoned,
// default-domain base (or collapsed untagged unit-0) row whose only role is
// carrying a fab* overlay (e.g. `interfaces ge-0/0/0 { mtu 9000; description
// "fabric"; }`, which may still carry a kernel-assigned IPv6 link-local
// address). Such a row must not claim Domain 0 on fab.ParentIfindex in the XDP
// shim maps — doing so would poison {fab.ParentIfindex, untagged} against
// fab*'s management domain (999) and leak link-local addresses into Domain 0
// (#19308). Any zoned, tenant-VRF, VLAN-child, or globally-addressed transit
// row on the same ifindex returns false and keeps fail-closed conflict
// detection intact.
func isUnclaimedFabricParentRow(iface InterfaceSnapshot, fabParents map[int]struct{}) bool {
	if len(fabParents) == 0 || iface.Ifindex <= 0 {
		return false
	}
	if _, isFabParent := fabParents[iface.Ifindex]; !isFabParent {
		return false
	}
	if iface.VLANID != 0 || (iface.ParentIfindex != 0 && iface.ParentIfindex != iface.Ifindex) {
		return false
	}
	if iface.Zone != "" || iface.RoutingInstance != "" || iface.RoutingDomain != 0 {
		return false
	}
	for _, addr := range iface.Addresses {
		ip, _, err := net.ParseCIDR(addr.Address)
		if err != nil || ip == nil {
			continue
		}
		if !ip.IsLinkLocalUnicast() && addr.Scope != int(netlink.SCOPE_LINK) {
			return false
		}
	}
	return true
}

// localAddressShimDomain returns the XDP shim local-address routing domain for
// iface, or (0, false) when iface must not populate USERSPACE_LOCAL_V4/V6
// (#19308). fxp*/em* are never XDP-shimmed and are omitted completely; fab*
// uses ManagementVRFTableID (999, never Domain 0) so fabric-parent ingress
// matches fab*'s local addresses while default-table transit traffic never
// collides with them.
func localAddressShimDomain(iface InterfaceSnapshot) (uint32, bool) {
	if iface.AdminDisabled || unresolvedLo0LocalAddressOwner(iface) {
		return 0, false
	}
	if isManagementVRFInterface(iface) {
		if isFabricOverlayInterface(iface) {
			return uint32(config.ManagementVRFTableID), true
		}
		return 0, false
	}
	return iface.RoutingDomain, true
}
