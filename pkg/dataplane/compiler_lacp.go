package dataplane

import (
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/networkd"
)

// buildAEBondModels emits or upgrades systemd-networkd bond (.netdev/.network)
// and member (.network Bond=) models for every local-node ae* LAG interface
// (#20932).
//
// Runs after compileZones (buildInterfaceNetworkdModels) so existing entries
// emitted for ae* logical addresses or member physical ports are upgraded in
// place without duplicating ManagedInterfaces rows or editing compiler_iface.go.
//
// Kernel bond mode avoids split-brain with userspace-dp: under userspace-dp,
// static LAG, or passive LACP, kernel mode is `balance-xor` so Linux
// bonding.ko never sends LACPDUs or intercepts 0x8809 frames.
func buildAEBondModels(cfg *config.Config, result *CompileResult) {
	if cfg == nil || result == nil {
		return
	}
	specs := cfg.AEBondSpecsForLocalNode()
	if len(specs) == 0 {
		return
	}
	userspaceDP := cfg.UsesUserspaceDataplane()

	idxByName := make(map[string]int, len(result.ManagedInterfaces))
	for i := range result.ManagedInterfaces {
		idxByName[result.ManagedInterfaces[i].Name] = i
	}

	for _, spec := range specs {
		bondName := spec.LinuxName
		kernelMode := spec.EffectiveKernelBondMode(userspaceDP)
		if idx, ok := idxByName[bondName]; ok {
			mi := &result.ManagedInterfaces[idx]
			mi.IsBond = true
			mi.BondMode = kernelMode
			mi.LACPRate = spec.LACPRate
			mi.LACPSystemPriority = spec.LACPSystemPriority
			mi.MinLinks = spec.MinimumLinks
			mi.Disable = spec.Disable
			if mi.Description == "" {
				mi.Description = spec.Description
			}
			if mi.MTU == 0 && spec.MTU > 0 {
				mi.MTU = spec.MTU
			}
		} else {
			idxByName[bondName] = len(result.ManagedInterfaces)
			result.ManagedInterfaces = append(result.ManagedInterfaces, networkd.InterfaceConfig{
				Name:               bondName,
				IsBond:             true,
				BondMode:           kernelMode,
				LACPRate:           spec.LACPRate,
				LACPSystemPriority: spec.LACPSystemPriority,
				MinLinks:           spec.MinimumLinks,
				Addresses:          append([]string(nil), spec.Addresses...),
				PrimaryAddress:     spec.PrimaryAddress,
				PrimaryAddressV6:   spec.PrimaryAddressV6,
				PreferredAddress:   spec.PreferredAddress,
				PreferredAddressV6: spec.PreferredAddressV6,
				Description:        spec.Description,
				MTU:                spec.MTU,
				Disable:            spec.Disable,
			})
		}

		for _, memberLinux := range spec.LinuxMembers {
			if idx, ok := idxByName[memberLinux]; ok {
				mi := &result.ManagedInterfaces[idx]
				mi.BondMaster = bondName
				mi.Addresses = nil
			} else {
				var mac string
				if iface, err := result.cachedInterfaceByName(memberLinux); err == nil {
					mac = iface.HardwareAddr.String()
				}
				idxByName[memberLinux] = len(result.ManagedInterfaces)
				result.ManagedInterfaces = append(result.ManagedInterfaces, networkd.InterfaceConfig{
					Name:       memberLinux,
					MACAddress: mac,
					BondMaster: bondName,
				})
			}
		}
	}
}
