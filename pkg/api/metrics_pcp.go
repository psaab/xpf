package api

import (
	"github.com/prometheus/client_golang/prometheus"
	"github.com/psaab/xpf/pkg/pcp"
)

// collectPCPMetrics emits the xpf_nat_pcp_* Prometheus metric family (#19582).
func (c *xpfCollector) collectPCPMetrics(ch chan<- prometheus.Metric) {
	if c.deps.pcpStatsFn == nil {
		return
	}
	st := c.deps.pcpStatsFn()
	if st == nil {
		return
	}

	known := st.Announce + st.Map + st.Peer
	var other uint64
	if st.Requests > known {
		other = st.Requests - known
	}
	c.emitConstMetric(ch, c.natPCPRequestsTotal, prometheus.CounterValue, float64(st.Announce), "announce")
	c.emitConstMetric(ch, c.natPCPRequestsTotal, prometheus.CounterValue, float64(st.Map), "map")
	c.emitConstMetric(ch, c.natPCPRequestsTotal, prometheus.CounterValue, float64(st.Peer), "peer")
	c.emitConstMetric(ch, c.natPCPRequestsTotal, prometheus.CounterValue, float64(other), "other")

	for code, count := range st.Responses {
		c.emitConstMetric(ch, c.natPCPResponsesTotal, prometheus.CounterValue, float64(count), pcp.ResultName(uint8(code)))
	}

	c.emitConstMetric(ch, c.natPCPDropsTotal, prometheus.CounterValue, float64(st.DropNotInside), "not_inside")
	c.emitConstMetric(ch, c.natPCPDropsTotal, prometheus.CounterValue, float64(st.DropNotSubscriber), "not_subscriber")
	c.emitConstMetric(ch, c.natPCPDropsTotal, prometheus.CounterValue, float64(st.DropRateLimited), "rate_limited")
	c.emitConstMetric(ch, c.natPCPDropsTotal, prometheus.CounterValue, float64(st.DropQueueFull), "queue_full")
	c.emitConstMetric(ch, c.natPCPDropsTotal, prometheus.CounterValue, float64(st.DropShort), "short")

	c.emitConstMetric(ch, c.natPCPLeaseEventsTotal, prometheus.CounterValue, float64(st.Created), "created")
	c.emitConstMetric(ch, c.natPCPLeaseEventsTotal, prometheus.CounterValue, float64(st.Adopted), "adopted")
	c.emitConstMetric(ch, c.natPCPLeaseEventsTotal, prometheus.CounterValue, float64(st.Refreshed), "refreshed")
	c.emitConstMetric(ch, c.natPCPLeaseEventsTotal, prometheus.CounterValue, float64(st.Deleted), "deleted")
	c.emitConstMetric(ch, c.natPCPLeaseEventsTotal, prometheus.CounterValue, float64(st.Expired), "expired")
	c.emitConstMetric(ch, c.natPCPLeaseEventsTotal, prometheus.CounterValue, float64(st.Cleared), "cleared")
	c.emitConstMetric(ch, c.natPCPLeaseEventsTotal, prometheus.CounterValue, float64(st.Synced), "synced")

	c.emitConstMetric(ch, c.natPCPActiveLeases, prometheus.GaugeValue, float64(st.Active))
	c.emitConstMetric(ch, c.natPCPEpochSeconds, prometheus.GaugeValue, float64(st.Epoch))
	if st.ListenerStateKnown {
		c.emitConstMetric(ch, c.natPCPListenerActiveBindings, prometheus.GaugeValue, float64(st.BindingsActive))
		c.emitConstMetric(ch, c.natPCPListenerDesiredBindings, prometheus.GaugeValue, float64(st.BindingsDesired))
		degraded := 0.0
		if st.ListenerDegraded() {
			degraded = 1.0
		}
		c.emitConstMetric(ch, c.natPCPListenerDegraded, prometheus.GaugeValue, degraded)
		retrying := 0.0
		if st.ListenerRetrying {
			retrying = 1.0
		}
		c.emitConstMetric(ch, c.natPCPListenerRetrying, prometheus.GaugeValue, retrying)
	}
}
