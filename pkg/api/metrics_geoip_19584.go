package api

import (
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

// metrics_geoip_19584.go — #19584: Prometheus metrics for GeoIP country & ASN
// database health, record counts, and refresh status.
func (c *xpfCollector) initGeoIPDescriptors() {
	c.geoIPDBAgeSeconds = prometheus.NewDesc(
		"xpf_geoip_db_age_seconds",
		"Age in seconds since the loaded GeoIP database build timestamp, by database kind (country|asn); omitted when no database is loaded or build timestamp is unset (#19584, #20435).",
		[]string{"db"}, nil,
	)
	c.geoIPRecordsTotal = prometheus.NewDesc(
		"xpf_geoip_records_total",
		"Number of locally compiled desired GeoIP prefix records in the manager snapshot (may differ from dataplane helper until acknowledged), by database kind and IP family (#19584, #19819).",
		[]string{"db", "family"}, nil,
	)
	c.geoIPGeneration = prometheus.NewDesc(
		"xpf_geoip_generation",
		"Current locally compiled desired GeoIP table generation in the manager (#19819).",
		nil, nil,
	)
	c.geoIPDataplaneAcknowledgedGeneration = prometheus.NewDesc(
		"xpf_geoip_dataplane_acknowledged_generation",
		"Latest GeoIP table generation acknowledged as active by the live dataplane helper (0 when unacknowledged or after helper restart) (#19819).",
		nil, nil,
	)
	c.geoIPDataplaneRecordsTotal = prometheus.NewDesc(
		"xpf_geoip_dataplane_records_total",
		"Number of GeoIP prefix records acknowledged as active in the live dataplane helper multibit tries, by database kind and IP family (#19819).",
		[]string{"db", "family"}, nil,
	)
	c.geoIPLastRefreshTimestampSeconds = prometheus.NewDesc(
		"xpf_geoip_last_refresh_timestamp_seconds",
		"Unix timestamp of the last GeoIP database load or auto-update refresh attempt when GeoIP is configured (0 if never refreshed; omitted when unconfigured) (#19584, #20358).",
		nil, nil,
	)
	c.geoIPLastRefreshSuccess = prometheus.NewDesc(
		"xpf_geoip_last_refresh_success",
		"1 if the last GeoIP database load/refresh succeeded (ok or up-to-date), 0 otherwise (emitted only when GeoIP is configured) (#19584, #20358).",
		nil, nil,
	)
}

func (c *xpfCollector) emitGeoIPMetrics(ch chan<- prometheus.Metric) {
	if c == nil || c.deps.geoIPStatusFn == nil {
		return
	}
	st := c.deps.geoIPStatusFn()
	now := time.Now().UTC()

	// #20435: Only emit DB age when the corresponding DB is loaded with a
	// valid non-zero build timestamp; do not misreport absent or epoch-0 DBs.
	if st.CountryDB != nil && !st.CountryDB.Build.IsZero() && st.CountryDB.Build.Unix() > 0 {
		countryAge := now.Sub(st.CountryDB.Build).Seconds()
		if countryAge < 0 {
			countryAge = 0
		}
		c.emitConstMetric(ch, c.geoIPDBAgeSeconds, prometheus.GaugeValue, countryAge, "country")
	}
	if st.ASNDB != nil && !st.ASNDB.Build.IsZero() && st.ASNDB.Build.Unix() > 0 {
		asnAge := now.Sub(st.ASNDB.Build).Seconds()
		if asnAge < 0 {
			asnAge = 0
		}
		c.emitConstMetric(ch, c.geoIPDBAgeSeconds, prometheus.GaugeValue, asnAge, "asn")
	}

	c.emitConstMetric(ch, c.geoIPRecordsTotal, prometheus.GaugeValue, float64(st.NetsCountryV4), "country", "ipv4")
	c.emitConstMetric(ch, c.geoIPRecordsTotal, prometheus.GaugeValue, float64(st.NetsCountryV6), "country", "ipv6")
	c.emitConstMetric(ch, c.geoIPRecordsTotal, prometheus.GaugeValue, float64(st.NetsASNV4), "asn", "ipv4")
	c.emitConstMetric(ch, c.geoIPRecordsTotal, prometheus.GaugeValue, float64(st.NetsASNV6), "asn", "ipv6")

	c.emitConstMetric(ch, c.geoIPGeneration, prometheus.GaugeValue, float64(st.Generation))
	c.emitConstMetric(ch, c.geoIPDataplaneAcknowledgedGeneration, prometheus.GaugeValue, float64(st.AcknowledgedGeneration))

	c.emitConstMetric(ch, c.geoIPDataplaneRecordsTotal, prometheus.GaugeValue, float64(st.HelperNetsCountryV4), "country", "ipv4")
	c.emitConstMetric(ch, c.geoIPDataplaneRecordsTotal, prometheus.GaugeValue, float64(st.HelperNetsCountryV6), "country", "ipv6")
	c.emitConstMetric(ch, c.geoIPDataplaneRecordsTotal, prometheus.GaugeValue, float64(st.HelperNetsASNV4), "asn", "ipv4")
	c.emitConstMetric(ch, c.geoIPDataplaneRecordsTotal, prometheus.GaugeValue, float64(st.HelperNetsASNV6), "asn", "ipv6")

	if st.Configured && (!st.LastRefresh.IsZero() || st.LastRefreshStatus != "" || st.LastError != "") {
		lastTS := 0.0
		if !st.LastRefresh.IsZero() {
			lastTS = float64(st.LastRefresh.Unix())
		}
		c.emitConstMetric(ch, c.geoIPLastRefreshTimestampSeconds, prometheus.GaugeValue, lastTS)

		success := 0.0
		if (st.LastRefreshStatus == "ok" || st.LastRefreshStatus == "up-to-date") && st.LastError == "" {
			success = 1.0
		}
		c.emitConstMetric(ch, c.geoIPLastRefreshSuccess, prometheus.GaugeValue, success)
	}
}
