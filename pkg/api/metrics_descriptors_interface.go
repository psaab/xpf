package api

import "github.com/prometheus/client_golang/prometheus"

func (c *xpfCollector) initInterfaceDescriptors() {
	c.ifacePacketsTotal = prometheus.NewDesc(
		"xpf_interface_packets_total",
		"Total packets per interface.",
		[]string{"iface", "direction"}, nil,
	)
	c.ifaceBytesTotal = prometheus.NewDesc(
		"xpf_interface_bytes_total",
		"Total bytes per interface.",
		[]string{"iface", "direction"}, nil,
	)
	// #19588: normalized driver-level hardware drop counters from Linux
	// ETHTOOL_GSTATS (ethtool -S). Emitted only for interfaces whose NIC driver
	// exposes private drop statistics (mlx5_core, ice, i40e, ixgbe, ena,
	// virtio_net); omitted on virtual/non-ethtool devices.
	c.ifaceHWDropsTotal = prometheus.NewDesc(
		"xpf_interface_hw_drops_total",
		"Hardware/driver-level NIC drop counters from ETHTOOL_GSTATS (ethtool -S), normalized by counter type (#19588).",
		[]string{"iface", "driver", "counter"}, nil,
	)
	// #3464 / #19503: per-interface counter-read scrape-error signal. A real
	// ReadInterfaceCounters failure (helper unavailable, snapshot not ready,
	// or missing expected AF_XDP binding) OMITS that interface's
	// xpf_interface_* samples (rather than emitting a misleading 0) and bumps
	// this monotonic counter, so a degraded interface-counter bridge is
	// alertable instead of silently reported as zero. Design-unbound
	// non-AF_XDP interfaces and logical VLAN children
	// (dataplane.ErrInterfaceCountersNotApplicable) as well as absent kernel
	// netdevs omit their samples WITHOUT bumping this counter. Distinct from
	// xpf_counter_read_errors_total: interface counters are intentionally
	// out of the #3345 security-counter contract, so they get their own
	// error metric (always emitted, 0 when healthy).
	c.interfaceCounterReadErrorsTotal = prometheus.NewDesc(
		"xpf_interface_counter_read_errors_total",
		"Total per-interface dataplane counter read failures during metric "+
			"scrapes. A failed read omits that interface's xpf_interface_* "+
			"samples instead of emitting a misleading 0. Design-unbound "+
			"non-AF_XDP interfaces, logical VLAN children, and absent kernel "+
			"netdevs omit samples without incrementing this counter (#19503). "+
			"Distinct from xpf_counter_read_errors_total (interface counters "+
			"are not security counters; #3464).",
		nil, nil,
	)
}
