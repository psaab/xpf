package daemon

import "github.com/psaab/xpf/pkg/logging"

// auditLogStats snapshots cumulative loss, rotation-failure, queue-drop, and
// wedge-recovery counters for local audit-log writers (event-mode security log
// and flow traceoptions) for the xpf_audit_log_* Prometheus families (#19508).
//
// Sibling of syslogDropStats (#9165/#16769): both LocalLogWriter and
// TraceWriter counters survive writer swaps, repeated identical-config commits,
// and disable/re-enable transitions via retired-writer accumulators.
//
// Nil-safe on purpose: called from a /metrics scrape, which races daemon
// startup and every commit that rebuilds either writer.
func (d *Daemon) auditLogStats() []logging.AuditLogStat {
	if d == nil {
		return nil
	}
	var out []logging.AuditLogStat
	if d.eventReader != nil {
		out = append(out, d.eventReader.LocalLogStats()...)
	}
	out = append(out, d.traceStats.Snapshot(&d.traceWriterPtr)...)
	return out
}
