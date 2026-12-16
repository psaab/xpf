package api

import (
	"strconv"

	"github.com/prometheus/client_golang/prometheus"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
)

// maxExportedMPLSLabelSeries bounds per-label Prometheus cardinality so large
// dynamic LDP/BGP-LU label tables cannot OOM Prometheus scrapes. Aggregate
// counters and `xpf_mpls_lfib_entries` always report the full table.
const maxExportedMPLSLabelSeries = 256

func (c *xpfCollector) initUserspaceMPLSDescriptors() {
	c.userspaceMPLSSwitchedPacketsTotal = prometheus.NewDesc(
		"xpf_mpls_switched_packets_total",
		"Total MPLS packets switched in transit (swap, swap-and-push, PHP).",
		nil, nil,
	)
	c.userspaceMPLSSwitchedBytesTotal = prometheus.NewDesc(
		"xpf_mpls_switched_bytes_total",
		"Total MPLS bytes switched in transit.",
		nil, nil,
	)
	c.userspaceMPLSImposedPacketsTotal = prometheus.NewDesc(
		"xpf_mpls_imposed_packets_total",
		"Total IP packets that had an MPLS label stack imposed.",
		nil, nil,
	)
	c.userspaceMPLSImposedBytesTotal = prometheus.NewDesc(
		"xpf_mpls_imposed_bytes_total",
		"Total bytes transmitted after MPLS label imposition.",
		nil, nil,
	)
	c.userspaceMPLSDisposedPacketsTotal = prometheus.NewDesc(
		"xpf_mpls_disposed_packets_total",
		"Total MPLS packets disposed at bottom-of-stack to IP forwarding, by address family.",
		[]string{"family"}, nil,
	)
	c.userspaceMPLSDisposedBytesTotal = prometheus.NewDesc(
		"xpf_mpls_disposed_bytes_total",
		"Total bytes disposed at bottom-of-stack to IP forwarding.",
		nil, nil,
	)
	c.userspaceMPLSDropsTotal = prometheus.NewDesc(
		"xpf_mpls_drops_total",
		"Total MPLS packets dropped by reason.",
		[]string{"reason"}, nil,
	)
	c.userspaceMPLSLFIBEntries = prometheus.NewDesc(
		"xpf_mpls_lfib_entries",
		"Current number of MPLS LFIB entries (static operator-installed and dynamic LDP/BGP-LU labels).",
		nil, nil,
	)
	c.userspaceMPLSLabelPacketsTotal = prometheus.NewDesc(
		"xpf_mpls_label_packets_total",
		"Per-label MPLS packets matched in the LFIB (capped at 256 labels).",
		[]string{"label", "action"}, nil,
	)
	c.userspaceMPLSLabelBytesTotal = prometheus.NewDesc(
		"xpf_mpls_label_bytes_total",
		"Per-label MPLS bytes matched in the LFIB (capped at 256 labels).",
		[]string{"label", "action"}, nil,
	)
}

func (c *xpfCollector) emitUserspaceMPLS(ch chan<- prometheus.Metric, status dpuserspace.ProcessStatus) {
	if status.MPLS == nil {
		return
	}
	ms := status.MPLS
	ch <- prometheus.MustNewConstMetric(c.userspaceMPLSSwitchedPacketsTotal, prometheus.CounterValue, float64(ms.SwitchedPackets))
	ch <- prometheus.MustNewConstMetric(c.userspaceMPLSSwitchedBytesTotal, prometheus.CounterValue, float64(ms.SwitchedBytes))
	ch <- prometheus.MustNewConstMetric(c.userspaceMPLSImposedPacketsTotal, prometheus.CounterValue, float64(ms.ImposedPackets))
	ch <- prometheus.MustNewConstMetric(c.userspaceMPLSImposedBytesTotal, prometheus.CounterValue, float64(ms.ImposedBytes))
	ch <- prometheus.MustNewConstMetric(c.userspaceMPLSDisposedPacketsTotal, prometheus.CounterValue, float64(ms.DisposedV4Packets), "ipv4")
	ch <- prometheus.MustNewConstMetric(c.userspaceMPLSDisposedPacketsTotal, prometheus.CounterValue, float64(ms.DisposedV6Packets), "ipv6")
	ch <- prometheus.MustNewConstMetric(c.userspaceMPLSDisposedBytesTotal, prometheus.CounterValue, float64(ms.DisposedBytes))
	ch <- prometheus.MustNewConstMetric(c.userspaceMPLSLFIBEntries, prometheus.GaugeValue, float64(len(ms.Labels)))

	dropReasons := []struct {
		reason string
		value  uint64
	}{
		{"ttl_expired", ms.TTLExpiredDrops},
		{"unknown_label", ms.UnknownLabelDrops},
		{"malformed", ms.MalformedDrops},
		{"stack_depth", ms.StackDepthDrops},
		{"reserved_label", ms.ReservedLabelDrops},
		{"disabled_interface", ms.DisabledIfaceDrops},
		{"mtu_exceeded", ms.MTUExceededDrops},
		{"unresolved_nexthop", ms.UnresolvedNexthopDrops},
		{"multicast", ms.MulticastDrops},
		{"ha_standby", ms.HAStandbyDrops},
	}
	for _, d := range dropReasons {
		ch <- prometheus.MustNewConstMetric(c.userspaceMPLSDropsTotal, prometheus.CounterValue, float64(d.value), d.reason)
	}

	limit := len(ms.Labels)
	if limit > maxExportedMPLSLabelSeries {
		limit = maxExportedMPLSLabelSeries
	}
	for _, lbl := range ms.Labels[:limit] {
		labelStr := strconv.FormatUint(uint64(lbl.InLabel), 10)
		ch <- prometheus.MustNewConstMetric(c.userspaceMPLSLabelPacketsTotal, prometheus.CounterValue, float64(lbl.Packets), labelStr, lbl.Action)
		ch <- prometheus.MustNewConstMetric(c.userspaceMPLSLabelBytesTotal, prometheus.CounterValue, float64(lbl.Bytes), labelStr, lbl.Action)
	}
}
