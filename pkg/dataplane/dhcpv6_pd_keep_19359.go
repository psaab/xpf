package dataplane

import (
	"log/slog"

	"github.com/vishvananda/netlink"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/vipstamp"
)

// Seams over netlink for testing DHCPv6-PD keep-address discovery without a
// kernel (#19359). Production leaves them at vipstamp.Dump / netlink.LinkByIndex.
var (
	pdAddrStampDumpFn   = vipstamp.Dump
	pdAddrLinkByIndexFn = netlink.LinkByIndex
)

// configuredDHCPv6PDTargetNetdevs returns the set of resolved Linux netdev
// names targeted by any enabled DHCPv6-PD `update-router-advertisement` stanza
// in cfg (#19359). Used for two protections:
//   - marking networkd.InterfaceConfig.DHCPv6PDTarget so networkctl reconfigure
//     emits KeepConfiguration=yes and preserves both finite- and forever-
//     lifetime PD-derived LAN IPv6 addresses;
//   - preserving currently-installed ProtoDHCPv6PD-stamped kernel addresses
//     during dataplane reconcileInterfaceAddresses so unrelated commits do not
//     strip and flap the LAN router address.
func configuredDHCPv6PDTargetNetdevs(cfg *config.Config) map[string]bool {
	if cfg == nil {
		return nil
	}
	var out map[string]bool
	for _, ifc := range cfg.Interfaces.Interfaces {
		if ifc == nil || ifc.Disable {
			continue
		}
		for _, unit := range ifc.Units {
			if unit == nil || unit.Disable || unit.DHCPv6Client == nil || unit.DHCPv6Client.UpdateRAInterface == "" {
				continue
			}
			netdev := cfg.ResolveKernelIfName(unit.DHCPv6Client.UpdateRAInterface)
			if netdev == "" {
				continue
			}
			if out == nil {
				out = make(map[string]bool)
			}
			out[netdev] = true
		}
	}
	return out
}

// fillDHCPv6PDTargetKeep19359 marks DHCPv6PDTarget=true on every non-disabled
// ManagedInterfaces row that is targeted by a configured DHCPv6-PD
// `update-router-advertisement` stanza (#19359). Idempotent so both
// buildInterfaceNetworkdModels and the post-bond/bridge compile tail can call
// it cleanly.
func fillDHCPv6PDTargetKeep19359(cfg *config.Config, result *CompileResult) {
	if cfg == nil || result == nil || len(result.ManagedInterfaces) == 0 {
		return
	}
	targets := configuredDHCPv6PDTargetNetdevs(cfg)
	if len(targets) == 0 {
		return
	}
	for i := range result.ManagedInterfaces {
		m := &result.ManagedInterfaces[i]
		if !m.Disable && !m.Unmanaged && targets[m.Name] {
			m.DHCPv6PDTarget = true
		}
	}
}

// dhcpv6PDKeepAddrsByNetdev queries kernel addresses stamped with
// vipstamp.ProtoDHCPv6PD and returns them grouped by Linux netdev name for
// netdevs in targets (#19359). When targets is empty, performs zero netlink
// syscalls and returns nil.
func dhcpv6PDKeepAddrsByNetdev(targets map[string]bool) map[string][]string {
	if len(targets) == 0 {
		return nil
	}
	rows, err := pdAddrStampDumpFn()
	if err != nil {
		slog.Debug("dataplane: DHCPv6-PD address stamp dump failed; reconcile will skip PD keep preservation",
			"err", err)
		return nil
	}
	idxToName := make(map[int]string)
	var out map[string][]string
	for _, row := range rows {
		if !row.DHCPv6PDStamped() || !row.Prefix.IsValid() || !row.Prefix.Addr().Is6() {
			continue
		}
		name, ok := idxToName[row.LinkIndex]
		if !ok {
			if link, lerr := pdAddrLinkByIndexFn(row.LinkIndex); lerr == nil && link != nil && link.Attrs() != nil {
				name = link.Attrs().Name
			}
			idxToName[row.LinkIndex] = name
		}
		if name == "" || !targets[name] {
			continue
		}
		if out == nil {
			out = make(map[string][]string)
		}
		out[name] = append(out[name], row.Prefix.String())
	}
	return out
}
