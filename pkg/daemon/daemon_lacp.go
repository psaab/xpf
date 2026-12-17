package daemon

import (
	"fmt"
	"log/slog"
	"net"

	"github.com/psaab/xpf/pkg/config"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	"github.com/vishvananda/netlink"
)

// buildPktIOBondsForConfig resolves local-node enabled ae* 802.3ad LAG specs
// (including VLAN subinterfaces `aeX.<vid>`) against live kernel netlink links
// into wire payloads for userspace-dp `sync_pktio` (#20932).
func buildPktIOBondsForConfig(
	cfg *config.Config,
	lookupLink func(string) (netlink.Link, error),
) []dpuserspace.PktIOBondWire {
	if cfg == nil {
		return nil
	}
	specs := cfg.AEBondSpecsForLocalNode()
	if len(specs) == 0 {
		return nil
	}
	if lookupLink == nil {
		lookupLink = netlink.LinkByName
	}

	out := make([]dpuserspace.PktIOBondWire, 0, len(specs))
	for idx, spec := range specs {
		if spec.Disable || len(spec.Members) == 0 {
			continue
		}
		bondIfID := uint16(0xf000 + idx)
		var bondMAC string
		if link, err := lookupLink(spec.LinuxName); err == nil && link != nil {
			if attrs := link.Attrs(); attrs != nil {
				if attrs.Index > 0 && attrs.Index <= 0xffff {
					bondIfID = uint16(attrs.Index)
				}
				if len(attrs.HardwareAddr) == 6 {
					bondMAC = attrs.HardwareAddr.String()
				}
			}
		}

		members := make([]uint16, 0, len(spec.Members))
		active := make([]uint16, 0, len(spec.Members))
		memberMACs := make([]string, 0, len(spec.Members))
		memberNames := make([]string, 0, len(spec.Members))

		for i, junosName := range spec.Members {
			linuxName := spec.LinuxMembers[i]
			link, err := lookupLink(linuxName)
			if err != nil || link == nil || link.Attrs() == nil || link.Attrs().Index <= 0 || link.Attrs().Index > 0xffff {
				continue
			}
			attrs := link.Attrs()
			portID := uint16(attrs.Index)
			members = append(members, portID)
			memberNames = append(memberNames, junosName)
			if len(attrs.HardwareAddr) == 6 {
				memberMACs = append(memberMACs, attrs.HardwareAddr.String())
			} else {
				memberMACs = append(memberMACs, "")
			}
			if attrs.OperState == netlink.OperUp || (attrs.OperState == netlink.OperUnknown && attrs.Flags&net.FlagUp != 0) {
				active = append(active, portID)
			}
		}
		if len(members) == 0 {
			continue
		}

		var subifs []dpuserspace.PktIOBondSubifWire
		for _, sub := range spec.Subinterfaces {
			if sub.VlanID <= 0 || sub.VlanID > 4094 {
				continue
			}
			link, err := lookupLink(sub.LinuxName)
			if err != nil || link == nil || link.Attrs() == nil || link.Attrs().Index <= 0 || link.Attrs().Index > 0xffff {
				continue
			}
			subifs = append(subifs, dpuserspace.PktIOBondSubifWire{
				SubIfID: uint16(link.Attrs().Index),
				VlanID:  uint16(sub.VlanID),
			})
		}

		activeCopy := active
		out = append(out, dpuserspace.PktIOBondWire{
			BondIfID:           bondIfID,
			Name:               spec.Name,
			Members:            members,
			ActiveMembers:      &activeCopy,
			Subinterfaces:      subifs,
			MAC:                bondMAC,
			MemberMACs:         memberMACs,
			MemberNames:        memberNames,
			LACPMode:           spec.LACPMode,
			LACPRate:           spec.LACPRate,
			LACPSystemPriority: uint16(spec.LACPSystemPriority),
			MinLinks:           uint16(spec.MinimumLinks),
		})
	}
	return out
}

// syncPktIOBonds pushes local-node ae* 802.3ad / LACP bond definitions and
// live member carrier state to the userspace dataplane helper via `sync_pktio`
// (#20932). On failure, Manager.SyncPktIOBonds retains pktioSyncPending=true
// so the helper status loop automatically retries synchronization.
func (d *Daemon) syncPktIOBonds(cfg *config.Config) error {
	if d == nil {
		return nil
	}
	rt := d.dataplane()
	if rt == nil {
		return nil
	}
	adapter, ok := rt.(interface {
		Manager() *dpuserspace.Manager
	})
	if !ok {
		return nil
	}
	mgr := adapter.Manager()
	if mgr == nil {
		return nil
	}
	bonds := buildPktIOBondsForConfig(cfg, netlink.LinkByName)
	if _, err := mgr.SyncPktIOBonds(bonds); err != nil {
		slog.Warn("failed to sync 802.3ad/LACP bonds to userspace-dp (retained pktioSyncPending for retry)",
			"count", len(bonds), "err", err)
		return fmt.Errorf("sync pktio bonds: %w", err)
	}
	return nil
}
