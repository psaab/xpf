package api

import "github.com/prometheus/client_golang/prometheus"

func (c *xpfCollector) initSystemDescriptors() {
	c.sysCPUUser = prometheus.NewDesc(
		"xpf_system_cpu_user_percent",
		// #4707 / #19505: bounded-window delta (busyΔ/totalΔ), scaled by CPU
		// count, NOT the since-boot cumulative average. Omitted until the first
		// minimum window completes, on /proc/stat read failures, and on counter
		// resets; closely spaced multi-scraper requests reuse the last valid
		// cached percentage.
		"User+nice CPU utilization percentage over the last scrape interval "+
			"(summed across CPUs).",
		nil, nil,
	)
	c.sysCPUSystem = prometheus.NewDesc(
		"xpf_system_cpu_system_percent",
		// #4707 / #19505: bounded-window delta (busyΔ/totalΔ), scaled by CPU
		// count, omitted on /proc/stat read failures or counter resets, and
		// cached across closely spaced multi-scraper requests.
		"System CPU utilization percentage over the last scrape interval "+
			"(summed across CPUs).",
		nil, nil,
	)
	c.sysMemTotal = prometheus.NewDesc(
		"xpf_system_memory_total_bytes",
		"Total system memory in bytes.",
		nil, nil,
	)
	c.sysMemAvail = prometheus.NewDesc(
		"xpf_system_memory_available_bytes",
		"Available system memory in bytes.",
		nil, nil,
	)
	c.daemonUptime = prometheus.NewDesc(
		"xpf_daemon_uptime_seconds",
		"Daemon uptime in seconds.",
		nil, nil,
	)
	c.daemonMemRSS = prometheus.NewDesc(
		"xpf_daemon_memory_rss_bytes",
		"Daemon resident set size in bytes.",
		nil, nil,
	)
}
