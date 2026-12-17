package userspace

import (
	"fmt"
	"net"
	"sort"
	"strings"
	"sync/atomic"

	"github.com/psaab/xpf/pkg/config"
)

// VRRPActiveKey identifies one live VRRP instance by its resolved kernel
// interface name, VRID, and address family ("inet" or "inet6") (#20933/#20934).
type VRRPActiveKey struct {
	LinuxIf string
	GroupID int
	Family  string
}

type liveActiveVRRPBox20933 struct {
	fn func() map[VRRPActiveKey]bool
}

var liveActiveVRRPProvider20933 atomic.Pointer[liveActiveVRRPBox20933]

// SetLiveActiveVRRPProvider20933 registers the live VRRP active-state lookup
// callback (wired by pkg/daemon to vrrp.Manager.InstanceStates, #20933).
// Passing nil resets the provider to fail-closed (no groups active).
func SetLiveActiveVRRPProvider20933(fn func() map[VRRPActiveKey]bool) {
	if fn == nil {
		liveActiveVRRPProvider20933.Store(nil)
		return
	}
	liveActiveVRRPProvider20933.Store(&liveActiveVRRPBox20933{fn: fn})
}

// snapshotLiveActiveVRRP20933 queries the registered live VRRP state provider.
// Returns nil (fail-closed: zero active groups) when no provider is registered.
func snapshotLiveActiveVRRP20933() map[VRRPActiveKey]bool {
	box := liveActiveVRRPProvider20933.Load()
	if box == nil || box.fn == nil {
		return nil
	}
	return box.fn()
}

// isVRRPGroupMasterInMap20933 reports whether (linuxIf, vrid, family) is
// currently MASTER in active. Matches explicit family keys as well as
// empty-family (mixed) keys.
func isVRRPGroupMasterInMap20933(active map[VRRPActiveKey]bool, linuxIf string, vrid int, isV6 bool) bool {
	if len(active) == 0 || linuxIf == "" {
		return false
	}
	fam := "inet"
	if isV6 {
		fam = "inet6"
	}
	if active[VRRPActiveKey{LinuxIf: linuxIf, GroupID: vrid, Family: fam}] {
		return true
	}
	return active[VRRPActiveKey{LinuxIf: linuxIf, GroupID: vrid, Family: ""}]
}

// vrrpVirtualLinkLocalIP20933 derives the RFC 9568 IPv6 virtual router
// link-local address (`fe80::200:5eff:fe00:2<vrid>`) for vrid (1..255).
func vrrpVirtualLinkLocalIP20933(vrid int) string {
	if vrid < config.MinVRRPGroupID || vrid > config.MaxVRRPGroupID {
		return ""
	}
	ip := net.IP{
		0xfe, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x02, 0x00, 0x5e, 0xff, 0xfe, 0x00, 0x02, byte(vrid),
	}
	return ip.String()
}

// applyUnitVRRPSnapshot20933 populates dst's VRRP vMAC (live MASTER-only) and
// non-owner no-accept-data VIP fields from unit when non-nil (#20933).
func applyUnitVRRPSnapshot20933(dst *InterfaceSnapshot, unit *config.InterfaceUnit) {
	if dst == nil || unit == nil {
		return
	}
	dst.VRRPVirtualMACs, dst.VRRPNoAcceptIPs = collectUnitVRRPSnapshotFieldsWithState20933(
		dst.LinuxName, unit, snapshotLiveActiveVRRP20933(),
	)
}

// collectUnitVRRPSnapshotFields20933 uses the currently registered live VRRP
// active-state provider for linuxIf (retained for tests and callers).
func collectUnitVRRPSnapshotFields20933(linuxIf string, unit *config.InterfaceUnit) (vmacs, noAcceptIPs []string) {
	return collectUnitVRRPSnapshotFieldsWithState20933(linuxIf, unit, snapshotLiveActiveVRRP20933())
}

// collectUnitVRRPSnapshotFieldsWithState20933 extracts:
//   - vmacs: RFC VRRP virtual MACs (`00:00:5e:00:01:<vrid>` / `02:<vrid>`)
//     ONLY for groups currently MASTER in `active` (fail-closed when BACKUP or
//     when `active` is nil/empty so a BACKUP router never admits the MASTER's
//     unicast vMAC).
//   - noAcceptIPs: non-owner `no-accept-data` (`Accept_Mode=false`) virtual
//     IPs, including the RFC 9568 auto-derived IPv6 virtual link-local
//     `fe80::200:5eff:fe00:2<vrid>` for IPv6 groups.
//
// Address owners (priority 255) always accept data per RFC 5798/9568 §6.1.
// Output slices are deduplicated and sorted for wire determinism.
func collectUnitVRRPSnapshotFieldsWithState20933(
	linuxIf string,
	unit *config.InterfaceUnit,
	active map[VRRPActiveKey]bool,
) (vmacs, noAcceptIPs []string) {
	if unit == nil || unit.Disable || len(unit.VRRPGroups) == 0 {
		return nil, nil
	}
	vmacSet := make(map[string]struct{}, len(unit.VRRPGroups))
	noAcceptSet := make(map[string]struct{})
	for gk, vg := range unit.VRRPGroups {
		if vg == nil || vg.ID < config.MinVRRPGroupID || vg.ID > config.MaxVRRPGroupID {
			continue
		}
		isV6 := vrrpSnapshotGroupIsIPv6(gk, vg)
		if isVRRPGroupMasterInMap20933(active, linuxIf, vg.ID, isV6) {
			if mac := config.VRRPGroupVirtualMAC(isV6, vg.ID); mac != "" {
				vmacSet[mac] = struct{}{}
			}
		}
		if config.VRRPGroupAcceptDataOff(vg) {
			for _, rawVIP := range vg.VirtualAddresses {
				ipStr := canonicalVRRPSnapshotIP(rawVIP)
				if ipStr != "" {
					noAcceptSet[ipStr] = struct{}{}
				}
			}
			if isV6 {
				if vll := vrrpVirtualLinkLocalIP20933(vg.ID); vll != "" {
					noAcceptSet[vll] = struct{}{}
				}
			}
		}
	}
	if len(vmacSet) > 0 {
		vmacs = make([]string, 0, len(vmacSet))
		for m := range vmacSet {
			vmacs = append(vmacs, m)
		}
		sort.Strings(vmacs)
	}
	if len(noAcceptSet) > 0 {
		noAcceptIPs = make([]string, 0, len(noAcceptSet))
		for ip := range noAcceptSet {
			noAcceptIPs = append(noAcceptIPs, ip)
		}
		sort.Strings(noAcceptIPs)
	}
	return vmacs, noAcceptIPs
}

func vrrpSnapshotGroupIsIPv6(gk string, vg *config.VRRPGroup) bool {
	if idx := strings.LastIndex(gk, "_grp"); idx > 0 {
		addr := gk[:idx]
		if ip, _, err := net.ParseCIDR(addr); err == nil {
			return ip.To4() == nil
		}
		if ip := net.ParseIP(addr); ip != nil {
			return ip.To4() == nil
		}
	}
	if vg != nil {
		for _, vip := range vg.VirtualAddresses {
			if ip, _, err := net.ParseCIDR(vip); err == nil {
				return ip.To4() == nil
			}
			if ip := net.ParseIP(vip); ip != nil {
				return ip.To4() == nil
			}
		}
	}
	return false
}

func canonicalVRRPSnapshotIP(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if ip, _, err := net.ParseCIDR(s); err == nil && ip != nil {
		return ip.String()
	}
	if ip := net.ParseIP(s); ip != nil {
		return ip.String()
	}
	return ""
}

// formatVRRPActiveDebugKey formats a VRRPActiveKey for logs/tests.
func (k VRRPActiveKey) String() string {
	return fmt.Sprintf("%s/%d/%s", k.LinuxIf, k.GroupID, k.Family)
}
