package daemon

import (
	"context"
	"log/slog"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/routing"
)

type evpnDataplaneSyncer19576 interface {
	SyncEVPNFDB(domains []routing.EVPNDomainState) error
}

// initEVPNMirror constructs the daemon's non-blocking EVPN FDB mirror once at boot
// so the d.evpnMirror pointer is never reassigned during day-2 commits (#19576).
func (d *Daemon) initEVPNMirror() {
	if d == nil {
		return
	}
	d.evpnMirror = routing.NewEVPNFDBMirror(nil, 0, func(states []routing.EVPNDomainState) error {
		return d.pushEVPNFDBToDataplane(states)
	})
}

// reconcileEVPNMirror updates desired EVPN/VXLAN bridge domains on config apply.
// When zero bridge domains enable EVPN, the mirror stays completely idle (zero
// background polling) and never blocks reconcileRGState or shutdown (#19576).
func (d *Daemon) reconcileEVPNMirror(cfg *config.Config) {
	if d == nil || d.evpnMirror == nil {
		return
	}
	ctx := d.daemonCtx
	if ctx == nil {
		ctx = context.Background()
	}
	d.evpnMirror.Apply(ctx, cfg)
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
