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

// cliRatesSnapshot adapts the live API server's rolling rate history ring for
// local CLI `show interfaces rates [1s|1m]` (#19588, #19772-#19776).
func (d *Daemon) cliRatesSnapshot(window time.Duration, iface string) cli.RatesSnapshot {
	r, ok := d.liveAPIRatesSnapshot(window, iface)
	if !ok {
		return cli.RatesSnapshot{Window: window.String(), StepSec: 1}
	}
	convert := func(in []api.RateSample) []cli.RateSample {
		out := make([]cli.RateSample, len(in))
		for i, s := range in {
			out[i] = cli.RateSample{
				Time:                      s.Time,
				RxBps:                     s.RxBps,
				TxBps:                     s.TxBps,
				RxPps:                     s.RxPps,
				TxPps:                     s.TxPps,
				DropPps:                   s.DropPps,
				ActiveSessions:            s.ActiveSessions,
				ActiveSessionsUnavailable: s.ActiveSessionsUnavailable,
			}
		}
		return out
	}
	out := cli.RatesSnapshot{
		Sampled:               r.Sampled,
		AsOf:                  r.AsOf,
		Window:                r.Window,
		StepSec:               r.StepSec,
		Total:                 convert(r.Total),
		Interfaces:            make(map[string][]cli.RateSample, len(r.Interfaces)),
		UnavailableInterfaces: append([]string(nil), r.UnavailableInterfaces...),
		PartialTotal:          r.PartialTotal,
		OmittedInterfaces:     r.OmittedInterfaces,
	}
	for k, v := range r.Interfaces {
		out.Interfaces[k] = convert(v)
	}
	return out
}

// grpcRatesSnapshot adapts the live API server's rolling rate history ring for
// remote CLI `show interfaces rates [1s|1m]` over gRPC ShowText (#19588, #19772-#19776).
func (d *Daemon) grpcRatesSnapshot(window time.Duration, iface string) grpcapi.RatesSnapshot {
	r, ok := d.liveAPIRatesSnapshot(window, iface)
	if !ok {
		return grpcapi.RatesSnapshot{Window: window.String(), StepSec: 1}
	}
	convert := func(in []api.RateSample) []grpcapi.RateSample {
		out := make([]grpcapi.RateSample, len(in))
		for i, s := range in {
			out[i] = grpcapi.RateSample{
				Time:                      s.Time,
				RxBps:                     s.RxBps,
				TxBps:                     s.TxBps,
				RxPps:                     s.RxPps,
				TxPps:                     s.TxPps,
				DropPps:                   s.DropPps,
				ActiveSessions:            s.ActiveSessions,
				ActiveSessionsUnavailable: s.ActiveSessionsUnavailable,
			}
		}
		return out
	}
	out := grpcapi.RatesSnapshot{
		Sampled:               r.Sampled,
		AsOf:                  r.AsOf,
		Window:                r.Window,
		StepSec:               r.StepSec,
		Total:                 convert(r.Total),
		Interfaces:            make(map[string][]grpcapi.RateSample, len(r.Interfaces)),
		UnavailableInterfaces: append([]string(nil), r.UnavailableInterfaces...),
		PartialTotal:          r.PartialTotal,
		OmittedInterfaces:     r.OmittedInterfaces,
	}
	for k, v := range r.Interfaces {
		out.Interfaces[k] = convert(v)
	}
	return out
}
