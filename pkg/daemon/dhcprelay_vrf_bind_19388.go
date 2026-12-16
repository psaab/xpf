package daemon

import (
	"log/slog"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/routing"
)

// dhcprelay_vrf_bind_19388.go — #19388: resolve the Linux VRF master device
// (SO_BINDTODEVICE scope) for a DHCPv4/DHCPv6 relay interface and reconcile
// relay sessions when background VRF reassert moves a member or re-creates a
// VRF device.
//
// Resolution mirrors bindRoutingInstanceMembers (daemon_apply_interfaces.go)
// and webMgmtBindDevice (#16709):
//   - Management-class interfaces (fxp*/fab*/em*) -> vrf-mgmt (#11392 wins
//     over any tenant RI claim).
//   - Non-forwarding, non-reserved routing-instance members (and explicit
//     tunnel routing-instance stanzas) -> routing.VRFDeviceName(instance)
//     ("vrf-<instance>", #16664), excluding quarantined/conflicting devices
//     (#11060).
//   - Default-VRF interfaces and instance-type forwarding members -> ""
//     (unscoped).

// dhcpRelayVRFDeviceResolver builds a pre-indexed authored-interface -> Linux
// VRF master device resolver for cfg so reconcileDHCPRelay computes the
// routing-instance and management VRF tables once per Apply (#19388).
func dhcpRelayVRFDeviceResolver(cfg *config.Config) func(string) string {
	return interfaceVRFBindDeviceResolver(cfg)
}

// interfaceVRFBindDeviceResolver is the canonical authored-interface -> Linux
// VRF master device resolver shared by DHCP relay (#19388) and web-management
// (#16709, #20548). It mirrors bindRoutingInstanceMembers: management-class
// interfaces map to vrf-mgmt, non-forwarding/non-reserved/non-conflicting
// routing-instance members map to vrf-<instance>, and default-VRF or
// instance-type forwarding members resolve unscoped ("").
func interfaceVRFBindDeviceResolver(cfg *config.Config) func(string) string {
	if cfg == nil {
		return nil
	}
	tunMap := cfg.TunnelNameMap()
	mgmt := managementVRFIfaceSet(cfg)

	conflicts := riMemberDeviceConflicts(cfg)
	conflictByDevice := make(map[string]struct{}, len(conflicts))
	for _, c := range conflicts {
		if c.LinuxName != "" {
			conflictByDevice[c.LinuxName] = struct{}{}
		}
	}

	vrfByInstance := make(map[string]string, len(cfg.RoutingInstances))
	for _, ri := range cfg.RoutingInstances {
		if ri == nil || ri.Name == "" || ri.InstanceType == "forwarding" ||
			config.IsReservedRoutingInstanceName(ri.Name) {
			continue
		}
		vrfByInstance[ri.Name] = routing.VRFDeviceName(ri.Name)
	}

	byKernel := make(map[string]string)
	for _, ri := range cfg.RoutingInstances {
		if ri == nil {
			continue
		}
		vrfDev, ok := vrfByInstance[ri.Name]
		if !ok {
			continue
		}
		for _, key := range config.RoutingInstanceMemberDeviceKeysForInstance(cfg, tunMap, ri) {
			linuxName := key.LinuxName
			if linuxName == "" || config.IsManagementIfName(linuxName) {
				continue
			}
			if _, conflicted := conflictByDevice[linuxName]; conflicted {
				continue
			}
			if _, exists := byKernel[linuxName]; !exists {
				byKernel[linuxName] = vrfDev
			}
		}
	}
	// Explicit tunnel routing-instance stanzas claim their compiled Linux
	// device too (#11310).
	for linuxName, inst := range config.RoutingInstanceMemberLinuxNameOwners(cfg) {
		if linuxName == "" || config.IsManagementIfName(linuxName) {
			continue
		}
		if _, conflicted := conflictByDevice[linuxName]; conflicted {
			continue
		}
		if vrfDev, ok := vrfByInstance[inst]; ok {
			if _, exists := byKernel[linuxName]; !exists {
				byKernel[linuxName] = vrfDev
			}
		}
	}

	return func(ifname string) string {
		if ifname == "" {
			return ""
		}
		kernelName := cfg.ResolveKernelIfNameWith(ifname, tunMap)
		if mgmt[kernelName] {
			return config.ManagementVRFDeviceName
		}
		if config.IsManagementIfName(ifname) && len(mgmt) > 0 {
			return config.ManagementVRFDeviceName
		}
		return byKernel[kernelName]
	}
}

// reconcileDHCPRelayAfterVRFReassert re-runs reconcileDHCPRelay when a
// background VRF reassert tick re-binds a member or re-creates a VRF device so
// relay sessions whose VRFMasterMoveSeq advanced restart immediately (#19388).
func (d *Daemon) reconcileDHCPRelayAfterVRFReassert(cfg *config.Config) {
	if d == nil || d.dhcpRelay == nil {
		return
	}
	if cfg == nil && d.store != nil {
		cfg = d.store.ActiveConfig()
	}
	if cfg == nil || cfg.ForwardingOptions.DHCPRelay == nil {
		return
	}
	if err := d.reconcileDHCPRelay(cfg); err != nil {
		slog.Warn("dhcp-relay reconcile after VRF reassert failed; will retry",
			"err", err, "issue", "#19388")
	}
}
