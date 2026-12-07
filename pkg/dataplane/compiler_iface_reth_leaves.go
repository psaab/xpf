package dataplane

import (
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/networkd"
)

// ethtoolLinkDir is the systemd-networkd directory scanned once on startup for
// boot-applied 10-xpf-*.link files that forced speed/duplex via udev (#19478).
// Unexported package var so tests can redirect it into a temp dir.
var ethtoolLinkDir = networkd.DefaultNetworkDir

// rethStanzaPair resolves the (memberCfg, effectiveCfg) pair for cfgName so
// live actuators (ethtool, netlink admin state, RX-VLAN exemption, VLAN child
// admin state) and buildInterfaceNetworkdModels consult the exact same stanza
// of record (#19478):
//   - When cfgName is a RETH with a local physical member in RethToPhysical,
//     memberCfg is that local member stanza and effectiveCfg is the RETH stanza
//     (either may be nil if absent from cfg.Interfaces.Interfaces).
//   - When cfgName is itself a RETH physical member (RedundantParent != "")
//     whose parent RETH stanza exists, memberCfg is cfgName's stanza and
//     effectiveCfg is that parent RETH stanza.
//   - Otherwise, memberCfg and effectiveCfg are both
//     cfg.Interfaces.Interfaces[cfgName].
func rethStanzaPair(cfg *config.Config, cfgName string) (memberCfg, effectiveCfg *config.InterfaceConfig) {
	if cfg == nil || cfg.Interfaces.Interfaces == nil {
		return nil, nil
	}
	ifc := cfg.Interfaces.Interfaces[cfgName]
	if physCfgName, ok := cfg.RethToPhysical()[cfgName]; ok {
		return cfg.Interfaces.Interfaces[physCfgName], ifc
	}
	if ifc != nil && ifc.RedundantParent != "" {
		if rethCfg := cfg.Interfaces.Interfaces[ifc.RedundantParent]; rethCfg != nil {
			return ifc, rethCfg
		}
	}
	return ifc, ifc
}

// effectivePhysicalLinkLeaves returns the single stanza of record for physical
// link attributes on a RETH member (#19478): the physical member stanza is
// authoritative (standard Junos location), falling back to the RETH stanza
// when the member leaves a leaf unset. For non-RETH interfaces memberCfg and
// effectiveCfg are identical.
func effectivePhysicalLinkLeaves(memberCfg, effectiveCfg *config.InterfaceConfig) (speed, duplex, description string) {
	if memberCfg != nil {
		speed = memberCfg.Speed
		duplex = memberCfg.Duplex
		description = memberCfg.Description
	}
	if effectiveCfg != nil {
		if speed == "" {
			speed = effectiveCfg.Speed
		}
		if duplex == "" {
			duplex = effectiveCfg.Duplex
		}
		if description == "" {
			description = effectiveCfg.Description
		}
	}
	return speed, duplex, description
}

// effectiveInterfaceDisabled reports whether the physical netdev represented
// by (memberCfg, effectiveCfg) is administratively disabled (#19478). Disabling
// either the physical member stanza or the owning RETH stanza disables the
// netdev (logical OR) across live actuators and systemd-networkd.
func effectiveInterfaceDisabled(memberCfg, effectiveCfg *config.InterfaceConfig) bool {
	return (memberCfg != nil && memberCfg.Disable) ||
		(effectiveCfg != nil && effectiveCfg.Disable)
}

// effectiveUnitDisabled reports whether a logical unit (e.g. a VLAN child) is
// administratively disabled: either the unit itself, the physical member
// stanza, or the owning RETH stanza is disabled (#19478).
func effectiveUnitDisabled(memberCfg, effectiveCfg *config.InterfaceConfig, unit *config.InterfaceUnit) bool {
	return effectiveInterfaceDisabled(memberCfg, effectiveCfg) ||
		(unit != nil && unit.Disable)
}

// readEthtoolForcedFromLinkDir scans dir for xpf-managed .link files whose
// [Link] section forces a link mode (BitsPerSecond=, Duplex=full|half, or
// AutoNegotiation=no|false|0). udev applies .link files at boot/device-add,
// not on networkctl reload/reconfigure, so seeding the forced registry from
// on-disk boot .link files ensures deleting speed/duplex after boot issues
// `ethtool -s <if> autoneg on` live (#19478).
func readEthtoolForcedFromLinkDir(dir string) map[string]bool {
	forced := make(map[string]bool)
	if dir == "" {
		return forced
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			slog.Warn("failed to scan systemd-networkd .link files for forced ethtool modes",
				"dir", dir, "err", err)
		}
		return forced
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if !strings.HasPrefix(name, networkd.FilePrefix) || !strings.HasSuffix(name, ".link") {
			continue
		}
		expectedIface := strings.TrimSuffix(strings.TrimPrefix(name, networkd.FilePrefix), ".link")
		if expectedIface == "" {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			continue
		}
		if linkUnitForcesEthtoolMode(string(data), expectedIface) {
			forced[expectedIface] = true
		}
	}
	return forced
}

// linkUnitForcesEthtoolMode reports whether a 10-xpf-<iface>.link file targets
// expectedIface in [Link] and carries a forced speed/duplex/autoneg-off mode.
func linkUnitForcesEthtoolMode(content, expectedIface string) bool {
	section := ""
	nameMatched := false
	hasForcedMode := false
	for _, raw := range strings.Split(content, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = line
			continue
		}
		if section != "[Link]" {
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		val = strings.TrimSpace(val)
		switch key {
		case "Name":
			if val != expectedIface {
				return false
			}
			nameMatched = true
		case "BitsPerSecond":
			if val != "" && val != "0" {
				hasForcedMode = true
			}
		case "Duplex":
			if val == "full" || val == "half" {
				hasForcedMode = true
			}
		case "AutoNegotiation":
			if strings.EqualFold(val, "no") || strings.EqualFold(val, "false") ||
				strings.EqualFold(val, "off") || val == "0" {
				hasForcedMode = true
			}
		}
	}
	return nameMatched && hasForcedMode
}
