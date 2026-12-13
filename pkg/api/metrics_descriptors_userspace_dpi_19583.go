package api

import "github.com/prometheus/client_golang/prometheus"

// initUserspaceDPI19583Descriptors initializes Prometheus descriptors for the
// userspace per-worker L7 DPI engine (#19583).
func (c *xpfCollector) initUserspaceDPI19583Descriptors() {
	c.userspaceDPIEnabled = prometheus.NewDesc(
		"xpf_userspace_dpi_enabled",
		"Whether the userspace per-worker L7 DPI engine is currently enabled (1 = enabled, 0 = disabled).",
		nil, nil,
	)
	c.userspaceDPIPacketsInspected = prometheus.NewDesc(
		"xpf_userspace_dpi_packets_inspected_total",
		"Cumulative packets inspected by the userspace per-worker L7 DPI engine.",
		nil, nil,
	)
	c.userspaceDPIBytesInspected = prometheus.NewDesc(
		"xpf_userspace_dpi_bytes_inspected_total",
		"Cumulative payload bytes inspected by the userspace per-worker L7 DPI engine.",
		nil, nil,
	)
	c.userspaceDPIFlowsClassified = prometheus.NewDesc(
		"xpf_userspace_dpi_flows_classified_total",
		"Cumulative flows classified to an L7 protocol or custom signature by the userspace DPI engine.",
		nil, nil,
	)
	c.userspaceDPIFlowsBypassed = prometheus.NewDesc(
		"xpf_userspace_dpi_flows_bypassed_finalized_total",
		"Cumulative packets that bypassed L7 DPI inspection because their flow was already finalized.",
		nil, nil,
	)
	c.userspaceDPILateBindingDenies = prometheus.NewDesc(
		"xpf_userspace_dpi_late_binding_denies_total",
		"Cumulative sessions denied or rejected by late-binding dynamic-application / category policy after L7 classification.",
		nil, nil,
	)
	c.userspaceDPICustomHits = prometheus.NewDesc(
		"xpf_userspace_dpi_custom_signature_hits_total",
		"Cumulative flows matched by operator-defined custom L7 hostname/SNI/port/payload signatures.",
		nil, nil,
	)
	c.userspaceDPIProtocolFlows = prometheus.NewDesc(
		"xpf_userspace_dpi_protocol_flows_total",
		"Cumulative flows classified per L7 protocol by the userspace DPI engine.",
		[]string{"protocol"}, nil,
	)
}
