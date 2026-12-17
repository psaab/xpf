package daemon

import (
	"time"

	"github.com/psaab/xpf/pkg/api"
	"github.com/psaab/xpf/pkg/cli"
	"github.com/psaab/xpf/pkg/grpcapi"
)

func (d *Daemon) liveAPIRatesSnapshot(window time.Duration, iface string) (api.RatesResponse, bool) {
	m := d.mgmt.Load()
	if m == nil {
		return api.RatesResponse{}, false
	}
	m.mu.Lock()
	srv := m.srv
	m.mu.Unlock()
	if srv == nil {
		return api.RatesResponse{}, false
	}
	return srv.RatesSnapshot(window, iface), true
}

// ratesSnapshotFromResponse transfers an already-detached api.RatesResponse
// into the shared RatesSnapshot representation without copying per-interface
// sample history slices (#20791).
func ratesSnapshotFromResponse(r api.RatesResponse) grpcapi.RatesSnapshot {
	return grpcapi.RatesSnapshot{
		Sampled:               r.Sampled,
		AsOf:                  r.AsOf,
		Window:                r.Window,
		StepSec:               r.StepSec,
		Total:                 r.Total,
		Interfaces:            r.Interfaces,
		UnavailableInterfaces: r.UnavailableInterfaces,
		PartialTotal:          r.PartialTotal,
		OmittedInterfaces:     r.OmittedInterfaces,
	}
}

// cliRatesSnapshot adapts the live API server's rolling rate history ring for
// local CLI `show interfaces rates [1s|1m]` (#19588, #19772-#19776, #20791).
func (d *Daemon) cliRatesSnapshot(window time.Duration, iface string) cli.RatesSnapshot {
	r, ok := d.liveAPIRatesSnapshot(window, iface)
	if !ok {
		return cli.RatesSnapshot{Window: window.String(), StepSec: 1}
	}
	return ratesSnapshotFromResponse(r)
}

// grpcRatesSnapshot adapts the live API server's rolling rate history ring for
// remote CLI `show interfaces rates [1s|1m]` over gRPC ShowText (#19588, #19772-#19776, #20791).
func (d *Daemon) grpcRatesSnapshot(window time.Duration, iface string) grpcapi.RatesSnapshot {
	r, ok := d.liveAPIRatesSnapshot(window, iface)
	if !ok {
		return grpcapi.RatesSnapshot{Window: window.String(), StepSec: 1}
	}
	return ratesSnapshotFromResponse(r)
}
