package api

import (
	"github.com/prometheus/client_golang/prometheus"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
)

func (c *xpfCollector) emitUserspaceCGNATPoolMetrics(
	ch chan<- prometheus.Metric,
	pool dpuserspace.SourceNATPoolStatus,
	labels []string,
) {
	if c.userspaceSNATPoolPBAActiveBlocks == nil {
		return
	}
	c.emitConstMetric(ch, c.userspaceSNATPoolPBAActiveBlocks,
		prometheus.GaugeValue, float64(pool.PBAActiveBlocks), labels...)
	c.emitConstMetric(ch, c.userspaceSNATPoolPBAQuarantinedBlocks,
		prometheus.GaugeValue, float64(pool.PBAQuarantinedBlocks), labels...)
	c.emitConstMetric(ch, c.userspaceSNATPoolPBASubscribers,
		prometheus.GaugeValue, float64(pool.PBASubscribers), labels...)
	c.emitConstMetric(ch, c.userspaceSNATPoolPBABlockAllocsTotal,
		prometheus.CounterValue, float64(pool.PBABlockAllocsTotal), labels...)
	c.emitConstMetric(ch, c.userspaceSNATPoolPBABlockFreesTotal,
		prometheus.CounterValue, float64(pool.PBABlockFreesTotal), labels...)
	c.emitConstMetric(ch, c.userspaceSNATPoolPBAGridExhaustionsTotal,
		prometheus.CounterValue, float64(pool.PBAGridExhaustionsTotal), labels...)
	c.emitConstMetric(ch, c.userspaceSNATPoolSubscriberQuotaHitsTotal,
		prometheus.CounterValue, float64(pool.SubscriberQuotaHitsTotal), labels...)
	c.emitConstMetric(ch, c.userspaceSNATPoolHairpinHitsTotal,
		prometheus.CounterValue, float64(pool.HairpinHitsTotal), labels...)
	c.emitConstMetric(ch, c.userspaceSNATPoolNATLogEventsEmittedTotal,
		prometheus.CounterValue, float64(pool.NATLogEventsEmittedTotal), labels...)
	c.emitConstMetric(ch, c.userspaceSNATPoolNATLogEventsDroppedTotal,
		prometheus.CounterValue, float64(pool.NATLogEventsDroppedTotal), labels...)
}

// collectNATAttributionMetrics emits the xpf_nat_attribution_* daemon-side
// RFC 8158 exporter stats (#19581 Seat 2 #13).
func (c *xpfCollector) collectNATAttributionMetrics(ch chan<- prometheus.Metric) {
	if c.deps.natAttributionStatsFn == nil || c.natAttributionEventsDroppedTotal == nil {
		return
	}
	st := c.deps.natAttributionStatsFn()
	if st == nil {
		return
	}
	c.emitConstMetric(ch, c.natAttributionEventsDroppedTotal,
		prometheus.CounterValue, float64(st.Dropped))
	c.emitConstMetric(ch, c.natAttributionIPFIXPacketsSentTotal,
		prometheus.CounterValue, float64(st.SentIPFIX))
	c.emitConstMetric(ch, c.natAttributionSyslogSentTotal,
		prometheus.CounterValue, float64(st.SentSyslog))
	c.emitConstMetric(ch, c.natAttributionSendFailuresTotal,
		prometheus.CounterValue, float64(st.SendFailed))
}
