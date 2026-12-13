package api

import (
	"sort"
	"strings"

	"github.com/prometheus/client_golang/prometheus"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
)

// allowedDPIProtocolLabels bounds Prometheus label cardinality for
// xpf_userspace_dpi_protocol_flows_total (#19583). Any unexpected key reported
// by an older/custom helper is folded into "other".
var allowedDPIProtocolLabels = map[string]struct{}{
	"tls": {}, "http": {}, "http2": {}, "quic": {}, "dns": {}, "ssh": {},
	"wireguard": {}, "ntp": {}, "bgp": {}, "smtp": {}, "redis": {},
	"postgres": {}, "mysql": {}, "other": {},
}

// emitUserspaceDPI19583 exports L7 DPI engine status and counters from
// ProcessStatus.DPIStatus (#19583). Emits zero gauges/counters when DPI is
// disabled or absent so operators can alert on unexpected disablement.
func (c *xpfCollector) emitUserspaceDPI19583(ch chan<- prometheus.Metric, status dpuserspace.ProcessStatus) {
	if status.DPIStatus == nil {
		c.emitConstMetric(ch, c.userspaceDPIEnabled, prometheus.GaugeValue, 0)
		c.emitConstMetric(ch, c.userspaceDPIPacketsInspected, prometheus.CounterValue, 0)
		c.emitConstMetric(ch, c.userspaceDPIBytesInspected, prometheus.CounterValue, 0)
		c.emitConstMetric(ch, c.userspaceDPIFlowsClassified, prometheus.CounterValue, 0)
		c.emitConstMetric(ch, c.userspaceDPIFlowsBypassed, prometheus.CounterValue, 0)
		c.emitConstMetric(ch, c.userspaceDPILateBindingDenies, prometheus.CounterValue, 0)
		c.emitConstMetric(ch, c.userspaceDPICustomHits, prometheus.CounterValue, 0)
		return
	}
	dpi := status.DPIStatus
	enabled := 0.0
	if dpi.Enabled {
		enabled = 1.0
	}
	c.emitConstMetric(ch, c.userspaceDPIEnabled, prometheus.GaugeValue, enabled)
	c.emitConstMetric(ch, c.userspaceDPIPacketsInspected, prometheus.CounterValue, float64(dpi.PacketsInspected))
	c.emitConstMetric(ch, c.userspaceDPIBytesInspected, prometheus.CounterValue, float64(dpi.BytesInspected))
	c.emitConstMetric(ch, c.userspaceDPIFlowsClassified, prometheus.CounterValue, float64(dpi.FlowsClassified))
	c.emitConstMetric(ch, c.userspaceDPIFlowsBypassed, prometheus.CounterValue, float64(dpi.FlowsBypassedFinalized))
	c.emitConstMetric(ch, c.userspaceDPILateBindingDenies, prometheus.CounterValue, float64(dpi.LateBindingDenies+dpi.LateBindingRejects))
	c.emitConstMetric(ch, c.userspaceDPICustomHits, prometheus.CounterValue, float64(dpi.CustomSignatureHits))

	if len(dpi.ProtocolFlows) > 0 {
		bounded := make(map[string]uint64, len(dpi.ProtocolFlows))
		for rawKey, cnt := range dpi.ProtocolFlows {
			label := strings.ToLower(strings.TrimSpace(rawKey))
			if _, ok := allowedDPIProtocolLabels[label]; !ok {
				label = "other"
			}
			bounded[label] += cnt
		}
		protos := make([]string, 0, len(bounded))
		for p := range bounded {
			protos = append(protos, p)
		}
		sort.Strings(protos)
		for _, p := range protos {
			c.emitConstMetric(ch, c.userspaceDPIProtocolFlows, prometheus.CounterValue, float64(bounded[p]), p)
		}
	}
}
