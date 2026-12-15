package daemon

import (
	"context"
	"log/slog"

	"github.com/psaab/xpf/pkg/config"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	"github.com/psaab/xpf/pkg/routing"
)

type evpnDataplaneSyncer19576 interface {
	SyncEVPNFDB(domains []routing.EVPNDomainState) error
}

type evpnLocalMACSource19809 interface {
	ExportLocalBridgeMACs(bdFilter string, limit uint32) ([]dpuserspace.EvpnLocalMacExportStatus, bool, error)
}

type evpnLocalMACRevalidator19881 interface {
	RevalidateLocalBridgeMACs(bdFilter string, agingSeconds uint64, candidates [][6]byte) (map[[6]byte]bool, error)
}

type daemonEVPNLocalMACSourceAdapter19809 struct {
	d *Daemon
}

func (a daemonEVPNLocalMACSourceAdapter19809) ExportLocalBridgeMACs(
	ctx context.Context,
	bdFilter string,
	limit uint32,
) ([]routing.EVPNLocalMAC, bool, error) {
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	if a.d == nil {
		return nil, false, nil
	}
	dp := a.d.dataplane()
	if dp == nil {
		return nil, false, nil
	}
	src, ok := dp.(evpnLocalMACSource19809)
	if !ok {
		return nil, false, nil
	}
	rows, truncated, err := src.ExportLocalBridgeMACs(bdFilter, limit)
	if err != nil {
		return nil, false, err
	}
	out := make([]routing.EVPNLocalMAC, 0, len(rows))
	for _, r := range rows {
		out = append(out, routing.EVPNLocalMAC{
			BridgeDomain:    r.BridgeDomain,
			VNI:             r.VNI,
			MAC:             r.MAC,
			Interface:       r.Interface,
			Ifindex:         r.Ifindex,
			VlanID:          r.VlanID,
			RedundancyGroup: r.RedundancyGroup,
			AgeSeconds:      r.AgeSeconds,
		})
	}
	return out, truncated, nil
}

// RevalidateLocalBridgeMACs delegates truncated-export revalidation to the
// userspace dataplane's bridge_mac_table view (#19881).
func (a daemonEVPNLocalMACSourceAdapter19809) RevalidateLocalBridgeMACs(
	ctx context.Context,
	bridgeDomain string,
	_ uint32,
	agingSeconds uint64,
	candidates [][6]byte,
) (map[[6]byte]bool, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if a.d == nil {
		return nil, dpuserspace.ErrUserspaceHelperNotRunning
	}
	dp := a.d.dataplane()
	if dp == nil {
		return nil, dpuserspace.ErrUserspaceHelperNotRunning
	}
	rev, ok := dp.(evpnLocalMACRevalidator19881)
	if !ok {
		return nil, dpuserspace.ErrUserspaceHelperNotRunning
	}
	return rev.RevalidateLocalBridgeMACs(bridgeDomain, agingSeconds, candidates)
}

// initEVPNMirror constructs the daemon's non-blocking EVPN FDB mirror and local
// MAC exporter once at boot so neither pointer is reassigned during day-2 commits (#19576/#19809).
func (d *Daemon) initEVPNMirror() {
	if d == nil {
		return
	}
	d.evpnMirror = routing.NewEVPNFDBMirror(nil, 0, func(states []routing.EVPNDomainState) error {
		return d.pushEVPNFDBToDataplane(states)
	})
	d.evpnExporter = routing.NewEVPNLocalMACExporter(
		daemonEVPNLocalMACSourceAdapter19809{d: d},
		nil,
		0,
		d.evpnLocalExportActive,
		func(byVNI map[uint32]map[string]bool) {
			if d.evpnMirror != nil {
				d.evpnMirror.SetExportedLocalMACs(byVNI)
			}
		},
	)
}

func (d *Daemon) evpnLocalExportActive(rg int) bool {
	if d == nil {
		return false
	}
	if d.cluster == nil {
		return true
	}
	if rg > 0 {
		return d.cluster.IsLocalPrimary(rg)
	}
	return d.cluster.IsLocalPrimary(0)
}

func (d *Daemon) nudgeEVPNLocalExport() {
	if d != nil && d.evpnExporter != nil {
		d.evpnExporter.Nudge()
	}
}

// reconcileEVPNMirror updates desired EVPN/VXLAN bridge domains on config apply.
// When zero bridge domains enable EVPN, both mirror and local exporter stay
// completely idle (zero background polling) and never block reconcileRGState or shutdown (#19576/#19809).
func (d *Daemon) reconcileEVPNMirror(cfg *config.Config) {
	if d == nil {
		return
	}
	ctx := d.daemonCtx
	if ctx == nil {
		ctx = context.Background()
	}
	if d.evpnMirror != nil {
		d.evpnMirror.Apply(ctx, cfg)
	}
	if d.evpnExporter != nil {
		d.evpnExporter.Apply(ctx, cfg)
	}
}

func (d *Daemon) pushEVPNFDBToDataplane(states []routing.EVPNDomainState) error {
	if d == nil {
		return nil
	}
	dp := d.dataplane()
	if dp == nil {
		return nil
	}
	syncer, ok := dp.(evpnDataplaneSyncer19576)
	if !ok {
		return nil
	}
	if err := syncer.SyncEVPNFDB(states); err != nil {
		slog.Debug("evpn fdb sync to userspace dataplane deferred (will retry)", "err", err)
		return err
	}
	return nil
}
