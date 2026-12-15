package api

import (
	"strconv"

	"github.com/prometheus/client_golang/prometheus"
)

func (c *xpfCollector) initLBDescriptors() {
	c.lbVIPsConfigured = prometheus.NewDesc(
		"xpf_lb_vips_configured",
		"Number of configured Maglev L4 load-balancer VIP services (#19580).",
		nil, nil,
	)
	c.lbAgentsActive = prometheus.NewDesc(
		"xpf_lb_agents_active",
		"Number of active TTL-leased external load-balancer health agents (#19580).",
		nil, nil,
	)
	c.lbDNATSessionsActive = prometheus.NewDesc(
		"xpf_lb_dnat_sessions_active",
		"Number of active stateful DNAT load-balancer reverse sessions in userspace-dp (#19580).",
		nil, nil,
	)
	c.lbBackendPacketsTotal = prometheus.NewDesc(
		"xpf_lb_backend_packets_total",
		"Cumulative forward packets steered by the Maglev L4 load balancer to a backend (#19580).",
		[]string{"vip", "protocol", "port", "mode", "backend"}, nil,
	)
	c.lbBackendBytesTotal = prometheus.NewDesc(
		"xpf_lb_backend_bytes_total",
		"Cumulative forward L3 bytes steered by the Maglev L4 load balancer to a backend (#19580).",
		[]string{"vip", "protocol", "port", "mode", "backend"}, nil,
	)
	c.lbBackendConnectionsTotal = prometheus.NewDesc(
		"xpf_lb_backend_connections_total",
		"Cumulative connections steered by the Maglev L4 load balancer to a backend (#19580).",
		[]string{"vip", "protocol", "port", "mode", "backend"}, nil,
	)
	c.lbBackendWeight = prometheus.NewDesc(
		"xpf_lb_backend_weight",
		"Effective Maglev weight of a load-balancer backend (0 = gracefully draining, #19580).",
		[]string{"vip", "protocol", "port", "mode", "backend"}, nil,
	)
}

func (c *xpfCollector) collectLBMetrics(ch chan<- prometheus.Metric) {
	if c.deps.lbStateFn == nil {
		return
	}
	st := c.deps.lbStateFn()
	c.emitConstMetric(ch, c.lbVIPsConfigured, prometheus.GaugeValue, float64(len(st.VIPs)))
	c.emitConstMetric(ch, c.lbAgentsActive, prometheus.GaugeValue, float64(st.AgentsActive))
	if st.DataplaneStatsOK {
		c.emitConstMetric(ch, c.lbDNATSessionsActive, prometheus.GaugeValue, float64(st.DNATSessionsActive))
	} else {
		c.counterReadErrors.Add(1)
	}
	for _, v := range st.VIPs {
		portStr := strconv.Itoa(int(v.Port))
		for _, b := range v.Backends {
			if st.DataplaneStatsOK && !b.StatsUnavailable {
				c.emitConstMetric(ch, c.lbBackendPacketsTotal, prometheus.CounterValue,
					float64(b.Packets), v.Name, v.Protocol, portStr, v.Mode, b.Address)
				c.emitConstMetric(ch, c.lbBackendBytesTotal, prometheus.CounterValue,
					float64(b.Bytes), v.Name, v.Protocol, portStr, v.Mode, b.Address)
				c.emitConstMetric(ch, c.lbBackendConnectionsTotal, prometheus.CounterValue,
					float64(b.Connections), v.Name, v.Protocol, portStr, v.Mode, b.Address)
			}
			c.emitConstMetric(ch, c.lbBackendWeight, prometheus.GaugeValue,
				float64(b.Weight), v.Name, v.Protocol, portStr, v.Mode, b.Address)
		}
	}
}
