package api

import (
	"sort"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/psaab/xpf/pkg/logging"
)

type auditLogSeriesKey struct {
	sink string
	path string
}

// aggregateAuditLogStatRows collapses duplicate (sink, path) rows after
// normalizing empty sinks to "security_log" and orders output deterministically
// (#19508, mirrors #19538 for remote syslog). Logging snapshots already
// aggregate per (sink, path); repeating the fold here guarantees unique
// Prometheus series even if combined or custom hooks supply colliding rows.
func aggregateAuditLogStatRows(stats []logging.AuditLogStat) []logging.AuditLogStat {
	if len(stats) == 0 {
		return nil
	}
	byKey := make(map[auditLogSeriesKey]int, len(stats))
	out := make([]logging.AuditLogStat, 0, len(stats))
	for _, st := range stats {
		if st.Sink == "" {
			st.Sink = logging.AuditLogSinkSecurityLog
		}
		k := auditLogSeriesKey{sink: st.Sink, path: st.Path}
		if idx, ok := byKey[k]; ok {
			out[idx].DroppedWrites += st.DroppedWrites
			out[idx].QueueDrops += st.QueueDrops
			out[idx].FailedRotations += st.FailedRotations
			out[idx].RecoveredWrites += st.RecoveredWrites
			continue
		}
		byKey[k] = len(out)
		out = append(out, st)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Sink != out[j].Sink {
			return out[i].Sink < out[j].Sink
		}
		return out[i].Path < out[j].Path
	})
	return out
}

// initAuditLogDescriptors declares the local audit-log loss, queue-drop,
// rotation-failure, and wedge-recovery Prometheus counter families (#19508).
func (c *xpfCollector) initAuditLogDescriptors() {
	labels := []string{"sink", "path"}
	c.auditLogWritesDropped = prometheus.NewDesc(
		"xpf_audit_log_writes_dropped_total",
		"Cumulative local audit-log lines dropped (write errors, unavailable/closed file, or async queue overflow), by sink and path (#19508).",
		labels, nil,
	)
	c.auditLogQueueDrops = prometheus.NewDesc(
		"xpf_audit_log_queue_drops_total",
		"Cumulative local audit-log lines dropped because the bounded async writer queue was full (subset of xpf_audit_log_writes_dropped_total), by sink and path (#19508).",
		labels, nil,
	)
	c.auditLogRotationsFailed = prometheus.NewDesc(
		"xpf_audit_log_rotations_failed_total",
		"Cumulative local audit-log rotations that could not complete (generation shift, directory fsync, rename, or reopen failure), by sink and path (#19508).",
		labels, nil,
	)
	c.auditLogWritesRecovered = prometheus.NewDesc(
		"xpf_audit_log_writes_recovered_total",
		"Cumulative times a rotation-wedged local audit-log writer successfully reopened its file, by sink and path (#19508).",
		labels, nil,
	)
}

// collectAuditLogStats emits the local audit-log loss and recovery counters.
// Emitted BEFORE the dataplane gate: local security logs and flow-trace
// writers are control-plane signals needed even when the dataplane is unloaded.
func (c *xpfCollector) collectAuditLogStats(ch chan<- prometheus.Metric) {
	if c.deps.auditLogStatsFn == nil {
		return
	}
	for _, st := range aggregateAuditLogStatRows(c.deps.auditLogStatsFn()) {
		c.emitConstMetric(ch, c.auditLogWritesDropped,
			prometheus.CounterValue, float64(st.DroppedWrites), st.Sink, st.Path)
		c.emitConstMetric(ch, c.auditLogQueueDrops,
			prometheus.CounterValue, float64(st.QueueDrops), st.Sink, st.Path)
		c.emitConstMetric(ch, c.auditLogRotationsFailed,
			prometheus.CounterValue, float64(st.FailedRotations), st.Sink, st.Path)
		c.emitConstMetric(ch, c.auditLogWritesRecovered,
			prometheus.CounterValue, float64(st.RecoveredWrites), st.Sink, st.Path)
	}
}
