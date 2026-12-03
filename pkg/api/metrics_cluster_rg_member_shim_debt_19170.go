package api

import (
	"slices"
	"sort"
	"strconv"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/psaab/xpf/pkg/cluster"
)

// initClusterRGMemberShimDebtDescriptors declares the #19170 per-RG RETH
// member-shim election debt gauge.
func (c *xpfCollector) initClusterRGMemberShimDebtDescriptors() {
	c.clusterRGMemberShimDebt = prometheus.NewDesc(
		"xpf_cluster_rg_member_shim_debt",
		"Whether a redundancy group currently carries RETH member-shim election debt (1 while __reth-member-shim__ is present in monitor failures, 0 otherwise).",
		[]string{"rg"}, nil,
	)
}

// collectClusterRGMemberShimDebt emits xpf_cluster_rg_member_shim_debt{rg}
// (0 or 1) for every configured redundancy group returned by the
// callback-free cluster monitor-failure snapshot (#19169/#19170).
//
// Emitted BEFORE the dataplane gate: a detached XDP shim or unloaded
// dataplane is exactly when an operator needs the cluster debt gauge.
// Reads debt presence from cluster.RethMemberShimMonitorIface in
// MonitorFails (never RG weight, which member-shim debt does not change).
func (c *xpfCollector) collectClusterRGMemberShimDebt(ch chan<- prometheus.Metric) {
	if c.deps.clusterRGMonitorFailuresFn == nil {
		return
	}
	groups := c.deps.clusterRGMonitorFailuresFn()
	if len(groups) == 0 {
		return
	}
	if len(groups) > 1 {
		// Copy before sorting so callers' slices are never mutated, and emit in
		// deterministic ascending RG order even when a test hook returns
		// unsorted groups.
		sorted := make([]cluster.GroupMonitorFailures, len(groups))
		copy(sorted, groups)
		sort.Slice(sorted, func(i, j int) bool { return sorted[i].GroupID < sorted[j].GroupID })
		groups = sorted
	}
	for _, g := range groups {
		v := 0.0
		if slices.Contains(g.MonitorFails, cluster.RethMemberShimMonitorIface) {
			v = 1
		}
		c.emitConstMetric(ch, c.clusterRGMemberShimDebt,
			prometheus.GaugeValue, v, strconv.Itoa(g.GroupID))
	}
}
