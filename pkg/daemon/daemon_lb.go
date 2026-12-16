package daemon

import (
	"errors"
	"log/slog"
	"net"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/lb"
)

type lbUserspaceDP interface {
	SyncLB(lb.Program) error
	LBStats() (*lb.DataplaneStats, error)
}

func (d *Daemon) lbDataplane() lbUserspaceDP {
	dp := d.dataplane()
	if dp == nil {
		return nil
	}
	if u, ok := dp.(lbUserspaceDP); ok {
		return u
	}
	return nil
}

func (d *Daemon) pushLBProgram(prog lb.Program) error {
	udp := d.lbDataplane()
	if udp == nil {
		return nil
	}
	if err := udp.SyncLB(prog); err != nil {
		slog.Warn("load-balancer: failed to sync program to userspace-dp", "err", err)
		return err
	}
	return nil
}

func (d *Daemon) readLBStats() (*lb.DataplaneStats, error) {
	udp := d.lbDataplane()
	if udp == nil {
		return nil, errors.New("load-balancer dataplane unavailable")
	}
	return udp.LBStats()
}

func (d *Daemon) resolveLBIfIndex(ifname string) int32 {
	if ifname == "" {
		return 0
	}
	if cfg := d.store.ActiveConfig(); cfg != nil {
		ifname = cfg.ResolveKernelIfName(ifname)
	}
	iface, err := net.InterfaceByName(ifname)
	if err != nil {
		return 0
	}
	return int32(iface.Index)
}

// reconcileLB applies committed `services load-balancer` VIP config to the
// health-agent manager and pushes the effective program to userspace-dp.
func (d *Daemon) reconcileLB(cfg *config.Config) {
	if d.lb == nil || cfg == nil {
		return
	}
	if err := d.lb.SetConfig(cfg.Services.LoadBalancer); err != nil {
		slog.Warn("load-balancer: failed to apply config", "err", err)
	}
	// SetConfig commits m.cfg even when the initial dataplane push returns a
	// transient error; still reconcile cached K8s backends so the effective
	// program converges as soon as push succeeds (#20168).
	d.reconcileK8sServiceBackendsForLB()
}

func (d *Daemon) lbState() lb.StateSnapshot {
	if d.lb == nil {
		if cfg := d.store.ActiveConfig(); cfg != nil {
			return lb.StateFromConfig(cfg.Services.LoadBalancer)
		}
		return lb.StateSnapshot{}
	}
	return d.lb.State()
}

func (d *Daemon) lbAgents() []lb.AgentInfo {
	if d.lb == nil {
		return nil
	}
	return d.lb.Agents()
}
