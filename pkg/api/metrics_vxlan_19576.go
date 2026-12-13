package api

import (
	"github.com/prometheus/client_golang/prometheus"

	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
)

func (c *xpfCollector) initUserspaceVxlanDescriptors() {
	c.vxlanEncapPacketsTotal = prometheus.NewDesc(
		"xpf_vxlan_encap_packets_total",
		"Total frames encapsulated into VXLAN overlay packets (#19576).",
		nil, nil,
	)
	c.vxlanEncapBytesTotal = prometheus.NewDesc(
		"xpf_vxlan_encap_bytes_total",
		"Total outer wire bytes encapsulated into VXLAN overlay packets (#19576).",
		nil, nil,
	)
	c.vxlanDecapPacketsTotal = prometheus.NewDesc(
		"xpf_vxlan_decap_packets_total",
		"Total VXLAN overlay packets decapsulated on local VTEPs (#19576).",
		nil, nil,
	)
	c.vxlanDecapBytesTotal = prometheus.NewDesc(
		"xpf_vxlan_decap_bytes_total",
		"Total inner Ethernet bytes decapsulated from VXLAN overlay packets (#19576).",
		nil, nil,
	)
	c.vxlanHeadEndReplicationsTotal = prometheus.NewDesc(
		"xpf_vxlan_head_end_replications_total",
		"Total BUM head-end replication copies sent across remote VXLAN VTEPs (#19576).",
		nil, nil,
	)
	c.vxlanPMTUICMPSentTotal = prometheus.NewDesc(
		"xpf_vxlan_pmtu_icmp_sent_total",
		"Total ICMPv4 Frag-Needed / ICMPv6 Packet-Too-Big replies sent for oversized L3->VXLAN packets (#19576).",
		nil, nil,
	)
	c.vxlanDropsTotal = prometheus.NewDesc(
		"xpf_vxlan_drops_total",
		"Total VXLAN overlay drops by bounded reason (split_horizon, invalid_header, unknown_vni, underlay_miss, ha_inactive, pmtu_exceeded, frame_too_large) (#19576).",
		[]string{"reason"}, nil,
	)
	c.vxlanActiveVteps = prometheus.NewDesc(
		"xpf_vxlan_active_vteps",
		"Current number of active remote VXLAN tunnel endpoints across bridge domains (#19576).",
		nil, nil,
	)
	c.vxlanEVPNRemoteMACs = prometheus.NewDesc(
		"xpf_vxlan_evpn_remote_macs",
		"Current number of EVPN Type-2 remote MAC entries programmed in userspace-dp (#19576).",
		nil, nil,
	)
}

func (c *xpfCollector) collectUserspaceVxlanStats(ch chan<- prometheus.Metric, status *dpuserspace.ProcessStatus) {
	if status == nil || status.VxlanStats == nil {
		return
	}
	s := status.VxlanStats
	ch <- prometheus.MustNewConstMetric(c.vxlanEncapPacketsTotal, prometheus.CounterValue, float64(s.EncapPackets))
	ch <- prometheus.MustNewConstMetric(c.vxlanEncapBytesTotal, prometheus.CounterValue, float64(s.EncapBytes))
	ch <- prometheus.MustNewConstMetric(c.vxlanDecapPacketsTotal, prometheus.CounterValue, float64(s.DecapPackets))
	ch <- prometheus.MustNewConstMetric(c.vxlanDecapBytesTotal, prometheus.CounterValue, float64(s.DecapBytes))
	ch <- prometheus.MustNewConstMetric(c.vxlanHeadEndReplicationsTotal, prometheus.CounterValue, float64(s.HeadEndReplications))
	ch <- prometheus.MustNewConstMetric(c.vxlanPMTUICMPSentTotal, prometheus.CounterValue, float64(s.PMTUICMPSent))
	ch <- prometheus.MustNewConstMetric(c.vxlanActiveVteps, prometheus.GaugeValue, float64(s.ActiveVteps))
	ch <- prometheus.MustNewConstMetric(c.vxlanEVPNRemoteMACs, prometheus.GaugeValue, float64(s.EVPNRemoteMACs))

	drops := []struct {
		reason string
		val    uint64
	}{
		{"split_horizon", s.SplitHorizonDropped},
		{"invalid_header", s.InvalidHeaderDropped},
		{"unknown_vni", s.UnknownVNIDropped},
		{"underlay_miss", s.UnderlayMissDropped},
		{"ha_inactive", s.HAInactiveDropped},
		{"pmtu_exceeded", s.PMTUExceeded},
		{"frame_too_large", s.FrameTooLargeDropped},
	}
	for _, d := range drops {
		ch <- prometheus.MustNewConstMetric(c.vxlanDropsTotal, prometheus.CounterValue, float64(d.val), d.reason)
	}
}
