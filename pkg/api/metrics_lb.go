package api

import (
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"golang.org/x/sync/singleflight"

	"github.com/psaab/xpf/pkg/lb"
)

// lbMetricsCacheTTL bounds scrape-driven lb_stats control-socket RPCs to at
// most one round trip per window when VIPs are configured (#20137, matching
// sessionGaugeTTL / #4162).
const lbMetricsCacheTTL = 3 * time.Second

type lbMetricsCache struct {
	mu          sync.Mutex
	sf          singleflight.Group
	snap        lb.StateSnapshot
	computedAt  time.Time
	valid       bool
	ttlOverride time.Duration
}

func (c *xpfCollector) lbMetricsTTLEffective() time.Duration {
	if c.lbCache.ttlOverride > 0 {
		return c.lbCache.ttlOverride
	}
	return lbMetricsCacheTTL
}

// lbStateCached returns the load-balancer state snapshot for /metrics scrapes,
// coalescing concurrent scrapes with singleflight and caching healthy
// configured snapshots for lbMetricsCacheTTL (#20137). Zero-VIP managers skip
// the dataplane stats RPC in lb.Manager.State() directly and are not cached so
// day-2 VIP creation appears on the next scrape immediately.
func (c *xpfCollector) lbStateCached() lb.StateSnapshot {
	ttl := c.lbMetricsTTLEffective()
	c.lbCache.mu.Lock()
	if c.lbCache.valid && time.Since(c.lbCache.computedAt) < ttl {
		snap := c.lbCache.snap
		c.lbCache.mu.Unlock()
		return snap
	}
	c.lbCache.mu.Unlock()

	v, _, _ := c.lbCache.sf.Do("lb-state", func() (any, error) {
		c.lbCache.mu.Lock()
		if c.lbCache.valid && time.Since(c.lbCache.computedAt) < ttl {
			snap := c.lbCache.snap
			c.lbCache.mu.Unlock()
			return snap, nil
		}
		c.lbCache.mu.Unlock()

		snap := c.deps.lbStateFn()
		c.lbCache.mu.Lock()
		if (len(snap.VIPs) > 0 || snap.DNATDrainPending) && snap.DataplaneStatsOK {
			c.lbCache.snap = snap
			c.lbCache.computedAt = time.Now()
			c.lbCache.valid = true
		} else {
			c.lbCache.valid = false
		}
		c.lbCache.mu.Unlock()
		return snap, nil
	})
	return v.(lb.StateSnapshot)
}

func (c *xpfCollector) initLBDescriptors() {
	c.lbVIPsConfigured = prometheus.NewDesc(
		"xpf_lb_vips_configured",
		"Number of configured Maglev L4 load-balancer VIP services (#19580).",
		nil, nil,
	)
	c.lbAgentsActive = prometheus.NewDesc(
		"xpf_lb_agents_active",
		"Number of active TTL-leased external load-balancer health agents (#19580).",
		nil, nil,
	)
	c.lbDNATSessionsActive = prometheus.NewDesc(
		"xpf_lb_dnat_sessions_active",
		"Number of active stateful DNAT load-balancer reverse sessions in userspace-dp (#19580).",
		nil, nil,
	)
	// Include canonical VIP address and backend target_port in per-backend
	// metric labels so target-port-only or VIP-address-only replacements
	// produce distinct Prometheus time series instead of continuing an
	// unrelated cumulative counter (#20710).
	lbBackendLabels := []string{"vip", "vip_address", "protocol", "port", "mode", "backend", "target_port"}
	c.lbBackendPacketsTotal = prometheus.NewDesc(
		"xpf_lb_backend_packets_total",
		"Cumulative forward packets steered by the Maglev L4 load balancer to a backend (#19580, #20710).",
		lbBackendLabels, nil,
	)
	c.lbBackendBytesTotal = prometheus.NewDesc(
		"xpf_lb_backend_bytes_total",
		"Cumulative forward L3 bytes steered by the Maglev L4 load balancer to a backend (#19580, #20710).",
		lbBackendLabels, nil,
	)
	c.lbBackendConnectionsTotal = prometheus.NewDesc(
		"xpf_lb_backend_connections_total",
		"Cumulative connections steered by the Maglev L4 load balancer to a backend (#19580, #20710).",
		lbBackendLabels, nil,
	)
	c.lbBackendWeight = prometheus.NewDesc(
		"xpf_lb_backend_weight",
		"Effective Maglev weight of a load-balancer backend (0 = gracefully draining, #19580, #20710).",
		lbBackendLabels, nil,
	)
}

func canonicalLBMetricAddr(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if addr, err := netip.ParseAddr(trimmed); err == nil {
		return addr.Unmap().String()
	}
	return trimmed
}

func (c *xpfCollector) collectLBMetrics(ch chan<- prometheus.Metric) {
	if c.deps.lbStateFn == nil {
		return
	}
	st := c.lbStateCached()
	c.emitConstMetric(ch, c.lbVIPsConfigured, prometheus.GaugeValue, float64(len(st.VIPs)))
	c.emitConstMetric(ch, c.lbAgentsActive, prometheus.GaugeValue, float64(st.AgentsActive))
	if len(st.VIPs) == 0 {
		if !st.DNATDrainPending {
			c.emitConstMetric(ch, c.lbDNATSessionsActive, prometheus.GaugeValue, 0)
			return
		}
		if st.DataplaneStatsOK {
			c.emitConstMetric(ch, c.lbDNATSessionsActive, prometheus.GaugeValue, float64(st.DNATSessionsActive))
		} else {
			c.counterReadErrors.Add(1)
		}
		return
	}
	if st.DataplaneStatsOK {
		c.emitConstMetric(ch, c.lbDNATSessionsActive, prometheus.GaugeValue, float64(st.DNATSessionsActive))
	} else {
		c.counterReadErrors.Add(1)
	}
	for _, v := range st.VIPs {
		portStr := strconv.Itoa(int(v.Port))
		vipAddr := canonicalLBMetricAddr(v.Address)
		for _, b := range v.Backends {
			beAddr := canonicalLBMetricAddr(b.Address)
			targetPortStr := strconv.Itoa(int(b.TargetPort))
			if st.DataplaneStatsOK && !b.StatsUnavailable {
				c.emitConstMetric(ch, c.lbBackendPacketsTotal, prometheus.CounterValue,
					float64(b.Packets), v.Name, vipAddr, v.Protocol, portStr, v.Mode, beAddr, targetPortStr)
				c.emitConstMetric(ch, c.lbBackendBytesTotal, prometheus.CounterValue,
					float64(b.Bytes), v.Name, vipAddr, v.Protocol, portStr, v.Mode, beAddr, targetPortStr)
				c.emitConstMetric(ch, c.lbBackendConnectionsTotal, prometheus.CounterValue,
					float64(b.Connections), v.Name, vipAddr, v.Protocol, portStr, v.Mode, beAddr, targetPortStr)
			}
			c.emitConstMetric(ch, c.lbBackendWeight, prometheus.GaugeValue,
				float64(b.Weight), v.Name, vipAddr, v.Protocol, portStr, v.Mode, beAddr, targetPortStr)
		}
	}
}
