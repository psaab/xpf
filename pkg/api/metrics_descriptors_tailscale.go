package api

import (
	"github.com/prometheus/client_golang/prometheus"
)

func (c *xpfCollector) initTailscaleDescriptors() {
	c.tailscaleEnabled = prometheus.NewDesc(
		"xpf_tailscale_enabled",
		"1 when native Tailscale dataplane termination is configured and enabled, 0 otherwise (#19578).",
		[]string{"interface"}, nil,
	)
	c.tailscaleHAActive = prometheus.NewDesc(
		"xpf_tailscale_ha_active",
		"1 when this node owns the active HA redundancy group for the Tailscale interface, 0 on standby (#19578).",
		[]string{"interface"}, nil,
	)
	c.tailscalePeers = prometheus.NewDesc(
		"xpf_tailscale_peers",
		"Current number of Tailscale peers by connectivity state (direct | derp | unconfirmed | offline) (#19578).",
		[]string{"interface", "state"}, nil,
	)
	c.tailscaleFastPathPacketsTotal = prometheus.NewDesc(
		"xpf_tailscale_wg_fastpath_packets_total",
		"Encrypted WireGuard transport packets processed on the zero-TUN AF_XDP fast path by direction (rx | tx) (#19578).",
		[]string{"interface", "direction"}, nil,
	)
	c.tailscaleFastPathBytesTotal = prometheus.NewDesc(
		"xpf_tailscale_wg_fastpath_bytes_total",
		"Inner IP payload bytes processed on the zero-TUN Tailscale AF_XDP fast path by direction (rx | tx) (#19578).",
		[]string{"interface", "direction"}, nil,
	)
	c.tailscaleFastPathDropsTotal = prometheus.NewDesc(
		"xpf_tailscale_wg_fastpath_drops_total",
		"Tailscale WireGuard fast-path packets dropped (AEAD, replay, or AllowedIPs failure) (#19578).",
		[]string{"interface"}, nil,
	)
	c.tailscaleDiscoEventsTotal = prometheus.NewDesc(
		"xpf_tailscale_disco_events_total",
		"Tailscale DISCO magic-probe queue events by kind (admitted | evictions) (#19578).",
		[]string{"interface", "event"}, nil,
	)
	c.tailscaleDERPShedTotal = prometheus.NewDesc(
		"xpf_tailscale_derp_shed_total",
		"Bulk DERP frames shed under queue pressure to protect DISCO liveness (#19578).",
		[]string{"interface"}, nil,
	)
	c.tailscalePuntQueueDepth = prometheus.NewDesc(
		"xpf_tailscale_punt_queue_depth",
		"Current number of non-data Tailscale control/DISCO/STUN frames queued for Go controller drain (#19578).",
		[]string{"interface"}, nil,
	)
	c.tailscalePuntQueueDropsTotal = prometheus.NewDesc(
		"xpf_tailscale_punt_queue_drops_total",
		"Non-DISCO control frames dropped because the Tailscale punt queue was full (#19578).",
		[]string{"interface"}, nil,
	)
	c.tailscaleHAStandbyDropsTotal = prometheus.NewDesc(
		"xpf_tailscale_ha_standby_drops_total",
		"Tailscale fast-path transit packets dropped while this node was HA standby (#19578).",
		[]string{"interface"}, nil,
	)
	c.tailscaleRoutes = prometheus.NewDesc(
		"xpf_tailscale_routes",
		"Tailscale subnet-router route count by direction (advertised | accepted) (#19578).",
		[]string{"interface", "direction"}, nil,
	)
}

func (c *xpfCollector) emitTailscaleMetrics(ch chan<- prometheus.Metric) {
	if c.deps.tailscaleStatusFn == nil {
		return
	}
	st := c.deps.tailscaleStatusFn()
	iface := st.Interface
	if iface == "" {
		iface = "ts0"
	}
	if !st.Enabled {
		c.emitConstMetric(ch, c.tailscaleEnabled, prometheus.GaugeValue, 0.0, iface)
		return
	}
	haActive := 0.0
	if st.HAActive {
		haActive = 1.0
	}
	c.emitConstMetric(ch, c.tailscaleEnabled, prometheus.GaugeValue, 1.0, iface)
	c.emitConstMetric(ch, c.tailscaleHAActive, prometheus.GaugeValue, haActive, iface)
	c.emitConstMetric(ch, c.tailscalePeers, prometheus.GaugeValue, float64(st.DirectPeers), iface, "direct")
	c.emitConstMetric(ch, c.tailscalePeers, prometheus.GaugeValue, float64(st.DERPPeers), iface, "derp")
	c.emitConstMetric(ch, c.tailscalePeers, prometheus.GaugeValue, float64(st.UnconfirmedPeers), iface, "unconfirmed")
	c.emitConstMetric(ch, c.tailscalePeers, prometheus.GaugeValue, float64(st.OfflinePeers), iface, "offline")
	c.emitConstMetric(ch, c.tailscaleFastPathPacketsTotal, prometheus.CounterValue, float64(st.FastPathRxPackets), iface, "rx")
	c.emitConstMetric(ch, c.tailscaleFastPathPacketsTotal, prometheus.CounterValue, float64(st.FastPathTxPackets), iface, "tx")
	c.emitConstMetric(ch, c.tailscaleFastPathBytesTotal, prometheus.CounterValue, float64(st.FastPathRxBytes), iface, "rx")
	c.emitConstMetric(ch, c.tailscaleFastPathBytesTotal, prometheus.CounterValue, float64(st.FastPathTxBytes), iface, "tx")
	c.emitConstMetric(ch, c.tailscaleFastPathDropsTotal, prometheus.CounterValue, float64(st.FastPathDrops), iface)
	c.emitConstMetric(ch, c.tailscaleDiscoEventsTotal, prometheus.CounterValue, float64(st.DiscoAdmitted), iface, "admitted")
	c.emitConstMetric(ch, c.tailscaleDiscoEventsTotal, prometheus.CounterValue, float64(st.DiscoEvictions), iface, "evictions")
	c.emitConstMetric(ch, c.tailscaleDERPShedTotal, prometheus.CounterValue, float64(st.DERPShed), iface)
	c.emitConstMetric(ch, c.tailscalePuntQueueDepth, prometheus.GaugeValue, float64(st.PuntQueueDepth), iface)
	c.emitConstMetric(ch, c.tailscalePuntQueueDropsTotal, prometheus.CounterValue, float64(st.PuntQueueDrops), iface)
	c.emitConstMetric(ch, c.tailscaleHAStandbyDropsTotal, prometheus.CounterValue, float64(st.HAStandbyDrops), iface)
	c.emitConstMetric(ch, c.tailscaleRoutes, prometheus.GaugeValue, float64(len(st.AdvertisedRoutes)), iface, "advertised")
	c.emitConstMetric(ch, c.tailscaleRoutes, prometheus.GaugeValue, float64(len(st.AcceptedRoutes)), iface, "accepted")
}
