package daemon

import (
	"context"
	"log/slog"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/routing"
)

type mplsDataplaneSyncer19810 interface {
	SyncMPLSRoutes(routes []routing.MPLSLabelRoute) error
}

// initMPLSWatcher constructs the daemon's non-blocking AF_MPLS route watcher
// once at boot so d.mplsWatcher is never reassigned during day-2 commits (#19810).
func (d *Daemon) initMPLSWatcher() {
	if d == nil {
		return
	}
	d.mplsWatcher = routing.NewMPLSWatcher(nil, nil, 0, 0, func(routes []routing.MPLSLabelRoute) error {
		return d.pushMPLSRoutesToDataplane(routes)
	})
}

// reconcileMPLSWatcher starts, nudges, or stops the live AF_MPLS netlink watcher
// based on active MPLS configuration. Stays completely idle (zero goroutines)
// when MPLS is not configured (#19810).
func (d *Daemon) reconcileMPLSWatcher(cfg *config.Config) {
	if d == nil || d.mplsWatcher == nil {
		return
	}
	ctx := d.daemonCtx
	if ctx == nil {
		ctx = context.Background()
	}
	d.mplsWatcher.Apply(ctx, cfg)
}

func (d *Daemon) pushMPLSRoutesToDataplane(routes []routing.MPLSLabelRoute) error {
	if d == nil {
		return nil
	}
	dp := d.dataplane()
	if dp == nil {
		return nil
	}
	syncer, ok := dp.(mplsDataplaneSyncer19810)
	if !ok {
		return nil
	}
	if err := syncer.SyncMPLSRoutes(routes); err != nil {
		slog.Debug("mpls dynamic route sync to userspace dataplane deferred (will retry)", "err", err)
		return err
	}
	return nil
}
