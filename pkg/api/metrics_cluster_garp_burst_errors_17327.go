package api

import "github.com/prometheus/client_golang/prometheus"

// initClusterGARPBurstErrorsDescriptors declares the #17327 (#2623) failover
// GARP/NA follow-up burst send-errors counter.
func (c *xpfCollector) initClusterGARPBurstErrorsDescriptors() {
	c.clusterGARPBurstSendErrorsTotal = prometheus.NewDesc(
		"xpf_cluster_garp_burst_send_errors_total",
		"Cumulative number of failover GARP/NA burst follow-up frames that failed to transmit (#2623/#17327). A non-zero climbing value means failover-convergence adverts are being dropped after the synchronous first frame.",
		nil, nil,
	)
}

// collectClusterGARPBurstErrors emits xpf_cluster_garp_burst_send_errors_total
// from the lock-free atomic cluster.BurstSendErrors counter (#17327).
//
// Emitted BEFORE the dataplane gate: failover GARP/NA follow-up send failures
// are a control-plane convergence signal that operators need even when the
// dataplane is unloaded or degraded.
func (c *xpfCollector) collectClusterGARPBurstErrors(ch chan<- prometheus.Metric) {
	if c.deps.clusterGARPBurstSendErrorsFn == nil {
		return
	}
	c.emitConstMetric(ch, c.clusterGARPBurstSendErrorsTotal,
		prometheus.CounterValue, float64(c.deps.clusterGARPBurstSendErrorsFn()))
}
