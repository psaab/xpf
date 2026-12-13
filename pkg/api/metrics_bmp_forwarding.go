package api

// Prometheus metrics for RFC 7854 BMP receiver and Intent-Based Weighted
// Forwarding Groups (#19579).

import (
	"github.com/prometheus/client_golang/prometheus"
)

func (c *xpfCollector) initBMPForwardingDescriptors() {
	c.bmpConnected = prometheus.NewDesc(
		"xpf_bmp_connected",
		"Whether the RFC 7854 BMP monitoring feed is currently connected (1 = connected, 0 = disconnected).",
		[]string{"table"}, nil,
	)
	c.bmpMessagesTotal = prometheus.NewDesc(
		"xpf_bmp_messages_total",
		"Cumulative BMP messages received by routing table.",
		[]string{"table"}, nil,
	)
	c.bmpRoutesTotal = prometheus.NewDesc(
		"xpf_bmp_routes_total",
		"Cumulative BMP route monitoring prefix updates applied by routing table.",
		[]string{"table"}, nil,
	)
	c.bmpParseErrorsTotal = prometheus.NewDesc(
		"xpf_bmp_parse_errors_total",
		"Cumulative malformed BMP frames or BGP UPDATE payloads rejected by routing table.",
		[]string{"table"}, nil,
	)
	c.bmpRejectedTotal = prometheus.NewDesc(
		"xpf_bmp_rejected_total",
		"Cumulative BMP TCP connections refused by the source prefix allow-list.",
		[]string{"table"}, nil,
	)
	c.bmpIdleDropsTotal = prometheus.NewDesc(
		"xpf_bmp_idle_drops_total",
		"Cumulative BMP connections dropped for making no progress before settling.",
		[]string{"table"}, nil,
	)
	c.bmpPeerUp = prometheus.NewDesc(
		"xpf_bmp_peer_up",
		"Monitored BGP peer session status reported via BMP (1 = up, 0 = down).",
		[]string{"table", "peer"}, nil,
	)
	c.forwardingGroupDecisionsTotal = prometheus.NewDesc(
		"xpf_forwarding_group_decisions_total",
		"Cumulative flow decisions steered onto an eligible member of a forwarding group.",
		[]string{"group"}, nil,
	)
	c.forwardingGroupFallbacksTotal = prometheus.NewDesc(
		"xpf_forwarding_group_fallbacks_total",
		"Cumulative flow decisions that fell back to FIB because no group member was eligible.",
		[]string{"group"}, nil,
	)
	c.forwardingGroupDropsTotal = prometheus.NewDesc(
		"xpf_forwarding_group_drops_total",
		"Cumulative flow decisions dropped because fallback=drop and no group member was eligible.",
		[]string{"group"}, nil,
	)
	c.forwardingMemberPacketsTotal = prometheus.NewDesc(
		"xpf_forwarding_member_packets_total",
		"Cumulative packets forwarded through a forwarding-group member.",
		[]string{"group", "member"}, nil,
	)
	c.forwardingMemberBytesTotal = prometheus.NewDesc(
		"xpf_forwarding_member_bytes_total",
		"Cumulative bytes forwarded through a forwarding-group member.",
		[]string{"group", "member"}, nil,
	)
	c.forwardingMemberSharePct = prometheus.NewDesc(
		"xpf_forwarding_member_share_pct",
		"Effective IPv4 new-flow traffic share percentage (0..100) for a forwarding-group member.",
		[]string{"group", "member"}, nil,
	)
	c.forwardingRedecidedTotal = prometheus.NewDesc(
		"xpf_forwarding_redecided_total",
		"Cumulative pinned flows forced to re-decide because their member became unusable or ineligible.",
		nil, nil,
	)
	c.forwardingAppResteeredTotal = prometheus.NewDesc(
		"xpf_forwarding_app_resteered_total",
		"Cumulative flows re-steered to a different forwarding member after late DPI application classification.",
		nil, nil,
	)
}

func (c *xpfCollector) collectBMPForwardingStats(ch chan<- prometheus.Metric) {
	if c.deps.bmpStatusFn != nil {
		st := c.deps.bmpStatusFn(false, 0)
		if st.Configured {
			tbl := st.Table
			if tbl == "" {
				tbl = "inet.0"
			}
			connVal := 0.0
			if st.Stats.Connected {
				connVal = 1
			}
			c.emitConstMetric(ch, c.bmpConnected, prometheus.GaugeValue, connVal, tbl)
			c.emitConstMetric(ch, c.bmpMessagesTotal, prometheus.CounterValue, float64(st.Stats.Messages), tbl)
			c.emitConstMetric(ch, c.bmpRoutesTotal, prometheus.CounterValue, float64(st.Stats.Routes), tbl)
			c.emitConstMetric(ch, c.bmpParseErrorsTotal, prometheus.CounterValue, float64(st.Stats.ParseErrors), tbl)
			c.emitConstMetric(ch, c.bmpRejectedTotal, prometheus.CounterValue, float64(st.Stats.Rejected), tbl)
			c.emitConstMetric(ch, c.bmpIdleDropsTotal, prometheus.CounterValue, float64(st.Stats.IdleDrops), tbl)
			for _, p := range st.Peers {
				upVal := 0.0
				if p.Up {
					upVal = 1
				}
				c.emitConstMetric(ch, c.bmpPeerUp, prometheus.GaugeValue, upVal, tbl, p.Addr.String())
			}
		}
	}

	if c.deps.forwardingMgrFn != nil {
		if mgr := c.deps.forwardingMgrFn(); mgr != nil {
			st := mgr.State()
			if st.Enabled {
				c.emitConstMetric(ch, c.forwardingRedecidedTotal, prometheus.CounterValue, float64(st.Redecided))
				c.emitConstMetric(ch, c.forwardingAppResteeredTotal, prometheus.CounterValue, float64(st.AppResteered))
				for _, g := range st.Groups {
					c.emitConstMetric(ch, c.forwardingGroupDecisionsTotal, prometheus.CounterValue, float64(g.Decisions), g.Name)
					c.emitConstMetric(ch, c.forwardingGroupFallbacksTotal, prometheus.CounterValue, float64(g.Fallbacks), g.Name)
					c.emitConstMetric(ch, c.forwardingGroupDropsTotal, prometheus.CounterValue, float64(g.Drops), g.Name)
					for _, m := range g.Members {
						c.emitConstMetric(ch, c.forwardingMemberPacketsTotal, prometheus.CounterValue, float64(m.Packets), g.Name, m.Name)
						c.emitConstMetric(ch, c.forwardingMemberBytesTotal, prometheus.CounterValue, float64(m.Bytes), g.Name, m.Name)
						c.emitConstMetric(ch, c.forwardingMemberSharePct, prometheus.GaugeValue, float64(m.SharePct), g.Name, m.Name)
					}
				}
			}
		}
	}
}
