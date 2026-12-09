package userspace

import (
	"fmt"

	"github.com/psaab/xpf/pkg/config"
)

// interfaceRowClusterDisabled reports whether a snapshot row is disabled
// CLUSTER-WIDE (its own interface/unit `disable`, or its owning `reth<N>`
// `disable`), as opposed to ONLY a node-local RETH physical member `disable`
// (#19306/#19478). A locally disabled RETH member fails its RG over to the
// healthy peer node, so peer-owned HA forwarding metadata (`EgressZone`,
// `ConnectedRGPeerOwned`, `zone_to_rgs`) must stay intact on the standby node
// while cluster-wide disabled RETHs/units and standalone disabled interfaces
// are fully fenced on both nodes.
func interfaceRowClusterDisabled(cfg *config.Config, iface InterfaceSnapshot) bool {
	if cfg == nil {
		return false
	}
	if !iface.IsUnit {
		ifc := cfg.Interfaces.Interfaces[iface.Name]
		if ifc == nil {
			return false
		}
		if ifc.RedundantParent != "" {
			reth := cfg.Interfaces.Interfaces[ifc.RedundantParent]
			if reth == nil {
				return false
			}
			if reth.Disable {
				return true
			}
			u0, ok := reth.Units[0]
			return ok && u0 != nil && u0.Disable && snapshotLinuxName(cfg, ifc.RedundantParent, reth, u0) == iface.LinuxName
		}
		if ifc.Disable {
			return true
		}
		u0, ok := ifc.Units[0]
		return ok && u0 != nil && u0.Disable && snapshotLinuxName(cfg, iface.Name, ifc, u0) == iface.LinuxName
	}
	s := cfg.SplitInterfaceUnitRef(iface.Name)
	baseName := iface.Name
	if s.HasUnit && s.Base != "" {
		baseName = s.Base
	}
	ifc := cfg.Interfaces.Interfaces[baseName]
	if ifc == nil {
		return false
	}
	if ifc.RedundantParent != "" {
		if reth := cfg.Interfaces.Interfaces[ifc.RedundantParent]; reth != nil && reth.Disable {
			return true
		}
	} else if ifc.Disable {
		return true
	}
	if s.HasUnit {
		if unitNum, _, err := config.CanonicalLogicalUnit(s.UnitTok); err == nil {
			if unit := ifc.Units[unitNum]; unit != nil && unit.Disable {
				return true
			}
		}
	}
	return false
}

// baseRowSnapshotZone returns the base row's Zone for buildInterfaceSnapshotsFrom
// (#19306). When the base row was not directly authored in a security zone and
// its Zone in zoneByInterface is purely a fan-up from unit references, prefer
// enabled (non-disabled) zoned units so an alphabetically-earlier disabled unit
// (e.g. disabled .100 in "alpha" beside enabled .200 in "trust") cannot stamp a
// stale zone onto the base row and cause a false zone contest or egress-zone
// corroboration drop in Rust. When ALL zoned units on the trunk are disabled,
// keep zoneByInterface[name] non-empty so AF_XDP binding-plan keys do not churn
// while Rust fences the disabled-only trunk base out of active zone/VRF state.
func baseRowSnapshotZone(
	cfg *config.Config,
	name string,
	iface *config.InterfaceConfig,
	zoneByInterface map[string]string,
	authored map[string]string,
) string {
	fallback := zoneByInterface[name]
	if fallback == "" || authored[name] != "" || cfg == nil || iface == nil || len(iface.Units) == 0 {
		return fallback
	}
	baseLinux := snapshotLinuxName(cfg, name, iface, nil)
	best := ""
	for num, unit := range iface.Units {
		if unit == nil || unit.Disable {
			continue
		}
		if unit.Tunnel != nil && unit.Tunnel.Name != "" &&
			snapshotLinuxName(cfg, name, iface, unit) != baseLinux {
			continue
		}
		z := zoneByInterface[fmt.Sprintf("%s.%d", name, num)]
		if z == "" {
			continue
		}
		if best == "" || z < best {
			best = z
		}
	}
	if best != "" {
		return best
	}
	return fallback
}
