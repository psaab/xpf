package dataplane

import (
	"fmt"
	"log/slog"

	"github.com/psaab/xpf/pkg/config"
	"github.com/vishvananda/netlink"
)

// ensureQinQSubInterfaceFn is the package-internal test seam for stacked QinQ
// kernel link creation, mirroring ensureVLANSubInterfaceFn (#20107).
var ensureQinQSubInterfaceFn = ensureQinQSubInterface

// qinQOuterVlanProtocol selects the Linux netlink VLAN protocol for a QinQ
// outer tag: 802.1Q when explicitly configured as 0x8100, and 802.1ad (0x88a8)
// otherwise (#20107).
func qinQOuterVlanProtocol(outerTPID uint16) netlink.VlanProtocol {
	if outerTPID == config.EtherType8021Q {
		return netlink.VLAN_PROTOCOL_8021Q
	}
	return netlink.VLAN_PROTOCOL_8021AD
}

// qinQOuterCarrierDisabled reports whether all configured units sharing outerVID
// on effectiveCfg are effectively disabled, so the shared outer S-VLAN carrier
// stays UP as long as at least one inner QinQ unit is enabled (#20107).
func qinQOuterCarrierDisabled(memberCfg, effectiveCfg *config.InterfaceConfig, outerVID int) bool {
	if effectiveCfg == nil {
		return effectiveUnitDisabled(memberCfg, nil, nil)
	}
	found := false
	for _, u := range effectiveCfg.Units {
		if u == nil || u.VlanID != outerVID {
			continue
		}
		found = true
		if !effectiveUnitDisabled(memberCfg, effectiveCfg, u) {
			return false
		}
	}
	if !found {
		return effectiveUnitDisabled(memberCfg, effectiveCfg, nil)
	}
	return true
}

// ensureVLANLinkWithProtocol ensures a single VLAN sub-interface named subName
// on parentName with the specified VLAN ID and protocol (802.1Q or 802.1ad),
// enforcing strict protocol-aware adoption provenance (#6916, #15215, #20107).
func ensureVLANLinkWithProtocol(
	parentName, subName string,
	vlanID int,
	proto netlink.VlanProtocol,
	disabled bool,
) (int, bool, error) {
	parent, err := vlanLinkByNameSeam(parentName)
	if err != nil {
		return 0, false, fmt.Errorf("parent interface %s: %w", parentName, err)
	}

	existing, err := vlanLinkByNameSeam(subName)
	if err == nil {
		if why := vlanAdoptionRefusalWithProtocol(existing, parent.Attrs().Index, vlanID, proto); why != "" {
			return 0, false, fmt.Errorf("%w: %s: %s",
				errVLANAdoptRefused, subName, why)
		}
		if disabled {
			if existing.Attrs().OperState == netlink.OperUp {
				if err := vlanLinkSetDownSeam(existing); err != nil {
					slog.Warn("disabled VLAN sub-interface is UP and could not be brought down",
						"name", subName, "parent", parentName, "vlan_id", vlanID, "err", err)
				}
			}
			return existing.Attrs().Index, false, nil
		}
		if existing.Attrs().OperState != netlink.OperUp {
			if err := vlanLinkSetUpSeam(existing); err != nil {
				slog.Warn("configured VLAN sub-interface is DOWN and the apply "+
					"will still report success: an adopted child could not be "+
					"brought up, so nothing forwards through it",
					"name", subName, "parent", parentName, "vlan_id", vlanID,
					"err", err)
			}
		}
		disableAcceptRA(subName)
		return existing.Attrs().Index, false, nil
	}

	vlan := &netlink.Vlan{
		LinkAttrs: netlink.LinkAttrs{
			Name:        subName,
			ParentIndex: parent.Attrs().Index,
		},
		VlanId:       vlanID,
		VlanProtocol: proto,
	}
	if err := vlanLinkAddSeam(vlan); err != nil {
		return 0, false, fmt.Errorf("create VLAN sub-interface %s: %w: %w",
			subName, errVLANCreateFailed, err)
	}

	link, err := vlanLinkByNameSeam(subName)
	if err != nil {
		return 0, true, fmt.Errorf("find created VLAN sub-interface %s: %w: %w",
			subName, errVLANBringUpFailed, err)
	}
	if disabled {
		disableAcceptRA(subName)
		return link.Attrs().Index, true, nil
	}
	if err := vlanLinkSetUpSeam(link); err != nil {
		return 0, true, fmt.Errorf("set VLAN sub-interface %s up: %w: %w",
			subName, errVLANBringUpFailed, err)
	}

	disableAcceptRA(subName)

	slog.Info("created stacked VLAN sub-interface",
		"name", subName, "parent", parentName, "vlan_id", vlanID,
		"protocol", proto.String(), "ifindex", link.Attrs().Index)

	return link.Attrs().Index, true, nil
}

// ensureQinQSubInterface ensures a stacked Linux kernel VLAN pair for a routed
// QinQ unit (#20107):
//  1. Outer S-VLAN carrier "<parent>.<outerVID>" on parentName with 802.1ad
//     (or 802.1Q when outerTPID == 0x8100).
//  2. Stacked inner C-VLAN child QinQSubInterfaceName(parentName, outerVID,
//     innerVID) on top of the outer carrier with 802.1Q.
//
// This gives the Linux host stack a real stacked receive device matching
// double-tagged ARP/NDP and host-bound frames passed by the userspace XDP shim.
func ensureQinQSubInterface(
	parentName string,
	outerVID, innerVID int,
	outerTPID uint16,
	outerDisabled, innerDisabled bool,
) (outerIfindex, innerIfindex int, innerName string, created bool, err error) {
	outerName := config.QinQOuterCarrierName(parentName, outerVID)
	innerName = config.QinQSubInterfaceName(parentName, outerVID, innerVID)

	outerProto := qinQOuterVlanProtocol(outerTPID)
	outerIdx, outerCreated, err := ensureVLANLinkWithProtocol(
		parentName, outerName, outerVID, outerProto, outerDisabled)
	if err != nil {
		return outerIdx, 0, innerName, outerCreated, err
	}

	innerIdx, innerCreated, err := ensureVLANLinkWithProtocol(
		outerName, innerName, innerVID, netlink.VLAN_PROTOCOL_8021Q, innerDisabled)
	return outerIdx, innerIdx, innerName, outerCreated || innerCreated, err
}

// qinQOuterMTUTarget20107 captures the outer S-VLAN carrier identity so its
// MTU can be reconciled to the physical parent's MTU both before the inner
// child write (when the parent is already at target) and right after
// attemptPhysMTU9841 raises the physical parent MTU (#20107/#20120).
type qinQOuterMTUTarget20107 struct {
	outerName    string
	outerIfindex int
	physIfindex  int
}

// reconcileQinQOuterCarrierMTU20107 aligns the outer QinQ carrier link's MTU
// to wantMTU, returning true when a netlink LinkSetMTU write succeeded (#20107).
func reconcileQinQOuterCarrierMTU20107(result *CompileResult, target *qinQOuterMTUTarget20107, wantMTU int) bool {
	if result == nil || target == nil || target.outerName == "" || wantMTU <= 0 {
		return false
	}
	outer, err := result.cachedLinkByName(target.outerName)
	if err != nil || outer == nil || outer.Attrs() == nil {
		var rerr error
		outer, rerr = result.retryLinkByName9841(target.outerName, target.outerIfindex, target.physIfindex, true)
		if rerr != nil || outer == nil || outer.Attrs() == nil {
			slog.Warn("failed to resolve QinQ outer carrier for MTU reconciliation",
				"name", target.outerName, "want_mtu", wantMTU, "first", err, "retry", rerr)
			return false
		}
	}
	if outer.Attrs().MTU == wantMTU {
		return false
	}
	if err := linkSetMTUSeam(outer, wantMTU); err != nil {
		slog.Debug("QinQ outer carrier MTU write deferred or refused",
			"name", target.outerName, "want_mtu", wantMTU, "err", err)
		return false
	}
	delete(result.linkCache, target.outerName)
	delete(result.linkIdxMap, target.outerIfindex)
	result.markHostMutated("set QinQ outer carrier MTU")
	slog.Info("set QinQ outer carrier MTU", "name", target.outerName, "mtu", wantMTU)
	return true
}

// reconcileQinQOuterCarrierBeforeChild20107 aligns the outer carrier MTU to
// parentWant (or the live physical parent MTU when no parent plan is active)
// before the inner 802.1Q child's MTU is written (#20107/#20120).
func reconcileQinQOuterCarrierBeforeChild20107(result *CompileResult, target *qinQOuterMTUTarget20107, physName string, parentWant int) {
	if result == nil || target == nil {
		return
	}
	want := parentWant
	if want <= 0 {
		if parent, err := result.cachedLinkByName(physName); err == nil && parent != nil && parent.Attrs() != nil {
			want = parent.Attrs().MTU
		}
	}
	reconcileQinQOuterCarrierMTU20107(result, target, want)
}
