package api

import (
	"github.com/prometheus/client_golang/prometheus"

	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
)

func (c *xpfCollector) initUserspaceL2Descriptors() {
	c.l2KnownUnicastTotal = prometheus.NewDesc(
		"xpf_l2_known_unicast_total",
		"Total L2 frames forwarded via known unicast MAC lookup (#19575).",
		nil, nil,
	)
	c.l2FloodedTotal = prometheus.NewDesc(
		"xpf_l2_flooded_total",
		"Total L2 BUM frames flooded across bridge-domain members (#19575).",
		nil, nil,
	)
	c.l2FloodCopiesTotal = prometheus.NewDesc(
		"xpf_l2_flood_copies_total",
		"Total L2 flood egress frame copies transmitted across bridge-domain members (#19575).",
		nil, nil,
	)
	c.l2LearnedTotal = prometheus.NewDesc(
		"xpf_l2_learned_total",
		"Total dynamic MAC entries learned in the userspace L2 FDB (#19575).",
		nil, nil,
	)
	c.l2MovedTotal = prometheus.NewDesc(
		"xpf_l2_moved_total",
		"Total dynamic MAC station moves observed across bridge-domain ports (#19575).",
		nil, nil,
	)
	c.l2AgedTotal = prometheus.NewDesc(
		"xpf_l2_aged_total",
		"Total dynamic MAC entries expired by aging sweeps (#19575).",
		nil, nil,
	)
	c.l2DropsTotal = prometheus.NewDesc(
		"xpf_l2_drops_total",
		"Total L2 frames dropped by reason (acl, acl_policed, hairpin, split_horizon, no_members, learn_full, flood_capped, ha_inactive, vlan_rewrite, mtu) (#19575).",
		[]string{"reason"}, nil,
	)
	c.l2BviPuntTotal = prometheus.NewDesc(
		"xpf_l2_bvi_punt_total",
		"Total L2 frames terminated on a userspace IRB/BVI into L3 routing (#19575).",
		nil, nil,
	)
	c.l2BviInjectTotal = prometheus.NewDesc(
		"xpf_l2_bvi_inject_total",
		"Total L3 egress frames injected into a bridge domain via IRB/BVI (#19575).",
		nil, nil,
	)
	c.l2BviArpRepliedTotal = prometheus.NewDesc(
		"xpf_l2_bvi_arp_replied_total",
		"Total ARP requests answered directly by a userspace IRB/BVI (#19575).",
		nil, nil,
	)
	c.l2MACEntries = prometheus.NewDesc(
		"xpf_l2_mac_entries",
		"Current number of entries in the userspace L2 MAC table (#19575).",
		nil, nil,
	)
	c.l2BridgeDomains = prometheus.NewDesc(
		"xpf_l2_bridge_domains",
		"Current number of configured userspace L2 bridge domains (#19575).",
		nil, nil,
	)
}

func (c *xpfCollector) collectUserspaceL2Stats(ch chan<- prometheus.Metric, status *dpuserspace.ProcessStatus) {
	if status == nil || status.L2Stats == nil {
		return
	}
	s := status.L2Stats
	ch <- prometheus.MustNewConstMetric(c.l2KnownUnicastTotal, prometheus.CounterValue, float64(s.KnownUnicast))
	ch <- prometheus.MustNewConstMetric(c.l2FloodedTotal, prometheus.CounterValue, float64(s.Flooded))
	ch <- prometheus.MustNewConstMetric(c.l2FloodCopiesTotal, prometheus.CounterValue, float64(s.FloodCopies))
	ch <- prometheus.MustNewConstMetric(c.l2LearnedTotal, prometheus.CounterValue, float64(s.Learned))
	ch <- prometheus.MustNewConstMetric(c.l2MovedTotal, prometheus.CounterValue, float64(s.Moved))
	ch <- prometheus.MustNewConstMetric(c.l2AgedTotal, prometheus.CounterValue, float64(s.Aged))
	ch <- prometheus.MustNewConstMetric(c.l2BviPuntTotal, prometheus.CounterValue, float64(s.BviPunt))
	ch <- prometheus.MustNewConstMetric(c.l2BviInjectTotal, prometheus.CounterValue, float64(s.BviInject))
	ch <- prometheus.MustNewConstMetric(c.l2BviArpRepliedTotal, prometheus.CounterValue, float64(s.BviArpReplied))
	ch <- prometheus.MustNewConstMetric(c.l2MACEntries, prometheus.GaugeValue, float64(s.MACEntries))
	ch <- prometheus.MustNewConstMetric(c.l2BridgeDomains, prometheus.GaugeValue, float64(s.BridgeDomainCount))

	drops := []struct {
		reason string
		val    uint64
	}{
		{"acl", s.ACLDropped},
		{"acl_policed", s.ACLPolicedDropped},
		{"hairpin", s.HairpinDropped},
		{"split_horizon", s.SplitHorizonDropped},
		{"no_members", s.NoMembersDropped},
		{"learn_full", s.LearnFull},
		{"flood_capped", s.FloodCapped},
		{"ha_inactive", s.HAInactiveDropped},
		{"vlan_rewrite", s.VlanRewriteErrors},
		{"mtu", s.MTUDropped},
	}
	for _, d := range drops {
		ch <- prometheus.MustNewConstMetric(c.l2DropsTotal, prometheus.CounterValue, float64(d.val), d.reason)
	}
}
