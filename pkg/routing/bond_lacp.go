package routing

import (
	"fmt"
	"log/slog"

	"github.com/psaab/xpf/pkg/config"
	"github.com/vishvananda/netlink"
)

// isAEBondInterface reports whether ifc represents a configured aggregated-
// ethernet (`ae<N>`) LAG rather than a chassis-cluster fabric bond (#20932).
func isAEBondInterface(ifc *config.InterfaceConfig) bool {
	if ifc == nil {
		return false
	}
	if ifc.BondMode == "active-backup" {
		return false
	}
	return config.IsAEInterfaceName(ifc.Name)
}

// applyLACPBondAttrs configures IEEE 802.3ad / balance-xor kernel bond
// parameters on a newly created netlink.Bond (LACP rate, layer3+4 transmit
// hash policy, min-links, and actor system priority).
func applyLACPBondAttrs(bond *netlink.Bond, ifc *config.InterfaceConfig) {
	if bond == nil || ifc == nil {
		return
	}
	opts := ifc.AggregatedEtherOpts
	switch bond.Mode {
	case netlink.BOND_MODE_802_3AD:
		if opts.EffectiveLACPRate() == config.LACPRateSlow {
			bond.LacpRate = netlink.BOND_LACP_RATE_SLOW
		} else {
			bond.LacpRate = netlink.BOND_LACP_RATE_FAST
		}
		bond.XmitHashPolicy = netlink.BOND_XMIT_HASH_POLICY_LAYER3_4
		if opts != nil && opts.MinimumLinks > 0 {
			bond.MinLinks = opts.MinimumLinks
		}
		if prio := opts.EffectiveLACPSystemPriority(); prio >= 1 && prio <= 65535 {
			bond.AdActorSysPrio = prio
		}
	case netlink.BOND_MODE_BALANCE_XOR:
		bond.XmitHashPolicy = netlink.BOND_XMIT_HASH_POLICY_LAYER3_4
		if opts != nil && opts.MinimumLinks > 0 {
			bond.MinLinks = opts.MinimumLinks
		}
	}
}

// reconcileAEBondAttrs converges drifted LACP / hash / min-links parameters on
// an existing KEPT or ADOPTED ae* kernel bond without flapping healthy links
// when attributes already match (#20932).
func (b *bondManager) reconcileAEBondAttrs(name string, existing *netlink.Bond, ifc *config.InterfaceConfig, sig bondSig) error {
	if existing == nil || ifc == nil || !isAEBondInterface(ifc) {
		return nil
	}
	if sig.mode != "802.3ad" && sig.mode != "balance-xor" {
		return nil
	}
	mod, ok := b.ops.(bondLinkModifier)
	if !ok {
		return nil
	}

	needModify := false
	patch := netlink.NewLinkBond(netlink.LinkAttrs{
		Name:  name,
		Index: existing.Attrs().Index,
	})
	if existing.XmitHashPolicy != netlink.BOND_XMIT_HASH_POLICY_LAYER3_4 {
		patch.XmitHashPolicy = netlink.BOND_XMIT_HASH_POLICY_LAYER3_4
		needModify = true
	}
	if sig.minLinks > 0 && existing.MinLinks != sig.minLinks {
		patch.MinLinks = sig.minLinks
		needModify = true
	}
	if sig.mode == "802.3ad" {
		wantRate := netlink.BOND_LACP_RATE_FAST
		if sig.lacpRate == config.LACPRateSlow {
			wantRate = netlink.BOND_LACP_RATE_SLOW
		}
		if existing.LacpRate != wantRate {
			patch.LacpRate = wantRate
			needModify = true
		}
		if sig.sysPrio >= 1 && sig.sysPrio <= 65535 && existing.AdActorSysPrio != sig.sysPrio {
			patch.AdActorSysPrio = sig.sysPrio
			needModify = true
		}
	}
	if !needModify {
		return nil
	}
	if err := mod.LinkModify(patch); err != nil {
		slog.Warn("failed to converge ae bond attributes", "name", name, "mode", sig.mode, "err", err)
		return fmt.Errorf("bond %s: modify ae attrs: %w", name, err)
	}
	return nil
}

// AEBondConfigsForApply builds normalized *config.InterfaceConfig descriptors
// for every local-node ae* LAG in cfg so bondManager.ApplyClusterBonds
// reconciles kernel bonds alongside fabric bonds (#20932).
//
// Kernel bond mode avoids split-brain with userspace-dp:
//   - Under userspace-dp, static LAG, or passive LACP, kernel mode is
//     `balance-xor` so Linux bonding.ko sends ZERO LACPDUs while `ae*` stays a
//     real netdev for IPs, routes, VLANs, and XDP_PASS traffic.
//   - Only non-userspace + `lacp active` uses kernel `802.3ad`.
func AEBondConfigsForApply(cfg *config.Config) []*config.InterfaceConfig {
	if cfg == nil {
		return nil
	}
	specs := cfg.AEBondSpecsForLocalNode()
	if len(specs) == 0 {
		return nil
	}
	userspaceDP := cfg.UsesUserspaceDataplane()
	out := make([]*config.InterfaceConfig, 0, len(specs))
	for _, spec := range specs {
		if len(spec.Members) == 0 {
			continue
		}
		var opts *config.AggregatedEtherOptions
		if ifc := cfg.Interfaces.Interfaces[spec.Name]; ifc != nil && ifc.AggregatedEtherOpts != nil {
			cp := *ifc.AggregatedEtherOpts
			cp.MinimumLinks = spec.MinimumLinks
			opts = &cp
		} else {
			opts = &config.AggregatedEtherOptions{
				LACPPeriodic:       spec.LACPRate,
				LACPSystemPriority: spec.LACPSystemPriority,
				MinimumLinks:       spec.MinimumLinks,
			}
		}
		out = append(out, &config.InterfaceConfig{
			Name:                spec.LinuxName,
			Description:         spec.Description,
			MTU:                 spec.MTU,
			Disable:             spec.Disable,
			BondMode:            spec.EffectiveKernelBondMode(userspaceDP),
			FabricMembers:       append([]string(nil), spec.Members...),
			AggregatedEtherOpts: opts,
		})
	}
	return out
}
