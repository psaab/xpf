package api

import (
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"

	"github.com/psaab/xpf/pkg/logging"
)

func gatherAuditLog19508(t *testing.T, c *xpfCollector) []*dto.MetricFamily {
	t.Helper()
	reg := prometheus.NewPedanticRegistry()
	if err := reg.Register(c); err != nil {
		t.Fatalf("register: %v", err)
	}
	mfs, err := reg.Gather()
	if err != nil {
		t.Fatalf("gather: %v", err)
	}
	return mfs
}

func auditLogSeries19508(mfs []*dto.MetricFamily, metricName string) map[string]float64 {
	out := map[string]float64{}
	for _, mf := range mfs {
		if mf.GetName() != metricName {
			continue
		}
		for _, m := range mf.GetMetric() {
			var parts []string
			for _, l := range m.GetLabel() {
				parts = append(parts, l.GetName()+"="+l.GetValue())
			}
			out[strings.Join(parts, ",")] = m.GetCounter().GetValue()
		}
	}
	return out
}

func TestAuditLogMetricsReachScrape19508(t *testing.T) {
	c := newCollector(&Server{
		auditLogStatsFn: func() []logging.AuditLogStat {
			return []logging.AuditLogStat{
				{
					Sink:            logging.AuditLogSinkSecurityLog,
					Path:            "/var/log/xpf/security.log",
					DroppedWrites:   11,
					QueueDrops:      4,
					FailedRotations: 2,
					RecoveredWrites: 1,
				},
				{
					Sink:            logging.AuditLogSinkFlowTrace,
					Path:            "/var/log/xpf-flow-trace/trace.log",
					DroppedWrites:   7,
					QueueDrops:      3,
					FailedRotations: 1,
					RecoveredWrites: 2,
				},
			}
		},
	})
	mfs := gatherAuditLog19508(t, c)

	secKey := "path=/var/log/xpf/security.log,sink=security_log"
	traceKey := "path=/var/log/xpf-flow-trace/trace.log,sink=flow_trace"

	if got := auditLogSeries19508(mfs, "xpf_audit_log_writes_dropped_total"); got[secKey] != 11 || got[traceKey] != 7 {
		t.Errorf("writes_dropped_total = %v", got)
	}
	if got := auditLogSeries19508(mfs, "xpf_audit_log_queue_drops_total"); got[secKey] != 4 || got[traceKey] != 3 {
		t.Errorf("queue_drops_total = %v", got)
	}
	if got := auditLogSeries19508(mfs, "xpf_audit_log_rotations_failed_total"); got[secKey] != 2 || got[traceKey] != 1 {
		t.Errorf("rotations_failed_total = %v", got)
	}
	if got := auditLogSeries19508(mfs, "xpf_audit_log_writes_recovered_total"); got[secKey] != 1 || got[traceKey] != 2 {
		t.Errorf("writes_recovered_total = %v", got)
	}
}

func TestAuditLogMetricsEmittedAtZeroAndDistinguishedBySink19508(t *testing.T) {
	c := newCollector(&Server{
		auditLogStatsFn: func() []logging.AuditLogStat {
			return []logging.AuditLogStat{
				{Sink: logging.AuditLogSinkSecurityLog, Path: "/shared/audit.log"},
				{Sink: logging.AuditLogSinkFlowTrace, Path: "/shared/audit.log", DroppedWrites: 5},
			}
		},
	})
	mfs := gatherAuditLog19508(t, c)
	for _, name := range []string{
		"xpf_audit_log_writes_dropped_total",
		"xpf_audit_log_queue_drops_total",
		"xpf_audit_log_rotations_failed_total",
		"xpf_audit_log_writes_recovered_total",
	} {
		got := auditLogSeries19508(mfs, name)
		if _, ok := got["path=/shared/audit.log,sink=security_log"]; !ok {
			t.Errorf("%s missing zero-value security_log series: %v", name, got)
		}
		if _, ok := got["path=/shared/audit.log,sink=flow_trace"]; !ok {
			t.Errorf("%s missing flow_trace series: %v", name, got)
		}
	}
	if v := auditLogSeries19508(mfs, "xpf_audit_log_writes_dropped_total")["path=/shared/audit.log,sink=flow_trace"]; v != 5 {
		t.Errorf("flow_trace writes_dropped_total = %v, want 5", v)
	}
}

func TestNoAuditLogHookEmitsNothing19508(t *testing.T) {
	c := newCollector(&Server{})
	mfs := gatherAuditLog19508(t, c)
	for _, name := range []string{
		"xpf_audit_log_writes_dropped_total",
		"xpf_audit_log_queue_drops_total",
		"xpf_audit_log_rotations_failed_total",
		"xpf_audit_log_writes_recovered_total",
	} {
		if got := auditLogSeries19508(mfs, name); len(got) != 0 {
			t.Errorf("unwired hook emitted %s: %v", name, got)
		}
	}
}

func TestNewServerCopiesAuditLogStatsHook19508(t *testing.T) {
	srv := NewServer(Config{
		AuditLogStatsFn: func() []logging.AuditLogStat {
			return []logging.AuditLogStat{
				{Sink: logging.AuditLogSinkSecurityLog, Path: "/var/log/xpf/security.log", DroppedWrites: 9},
			}
		},
	})
	if srv.auditLogStatsFn == nil {
		t.Fatal("NewServer dropped Config.AuditLogStatsFn")
	}
	mfs := gatherAuditLog19508(t, newCollector(srv))
	if got := auditLogSeries19508(mfs, "xpf_audit_log_writes_dropped_total")["path=/var/log/xpf/security.log,sink=security_log"]; got != 9 {
		t.Errorf("hook did not reach scrape through NewServer: got %v, want 9", got)
	}
}

func TestAuditLogMetricsAggregatesDuplicateRowsZeroGatherErrors19508(t *testing.T) {
	collector := newCollector(&Server{
		auditLogStatsFn: func() []logging.AuditLogStat {
			return []logging.AuditLogStat{
				// Empty sink normalizes to "security_log" and collapses with the second row.
				{Sink: "", Path: "/var/log/xpf/security.log", DroppedWrites: 2, QueueDrops: 1, FailedRotations: 1},
				{Sink: logging.AuditLogSinkSecurityLog, Path: "/var/log/xpf/security.log", DroppedWrites: 5, QueueDrops: 3, RecoveredWrites: 2},
			}
		},
	})
	ts := httptest.NewServer(newMetricsHandler(collector, 5*time.Second))
	defer ts.Close()

	body := scrapeMetrics19538(t, ts)
	if got := collector.gatherErrors.Load(); got != 0 {
		t.Fatalf("gatherErrors = %d, want 0; duplicate audit log series caused gather error", got)
	}
	for _, want := range []string{
		`xpf_audit_log_writes_dropped_total{path="/var/log/xpf/security.log",sink="security_log"} 7`,
		`xpf_audit_log_queue_drops_total{path="/var/log/xpf/security.log",sink="security_log"} 4`,
		`xpf_audit_log_rotations_failed_total{path="/var/log/xpf/security.log",sink="security_log"} 1`,
		`xpf_audit_log_writes_recovered_total{path="/var/log/xpf/security.log",sink="security_log"} 2`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("/metrics missing aggregated line %q", want)
		}
	}
}
