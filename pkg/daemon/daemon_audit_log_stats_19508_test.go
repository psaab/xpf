package daemon

import (
	"context"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/psaab/xpf/pkg/api"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/logging"
)

func scrapeDaemonMetrics19508(t *testing.T, d *Daemon) string {
	t.Helper()
	prodCfg := d.apiServerConfig(nil)
	if prodCfg.AuditLogStatsFn == nil {
		t.Fatal("apiServerConfig left AuditLogStatsFn nil")
	}
	srv := api.NewServer(api.Config{
		Addr:            "127.0.0.1:0",
		AuditLogStatsFn: prodCfg.AuditLogStatsFn,
	})
	ctx, cancel := context.WithCancel(context.Background())
	if err := srv.Start(ctx); err != nil {
		cancel()
		t.Fatalf("start API server: %v", err)
	}
	defer func() {
		cancel()
		srv.Wait()
	}()

	handler := srv.HTTPHandlerForTest()
	if handler == nil {
		t.Fatal("API server has no live HTTP handler")
	}
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, httptest.NewRequest("GET", "http://127.0.0.1/metrics", nil))
	if rr.Code != 200 {
		t.Fatalf("/metrics status = %d, want 200; body:\n%s", rr.Code, rr.Body.String())
	}
	return rr.Body.String()
}

func TestDaemonAuditLogStatsNilSafe19508(t *testing.T) {
	if got := (*Daemon)(nil).auditLogStats(); got != nil {
		t.Fatalf("nil daemon returned %v, want nil", got)
	}
	if got := (&Daemon{}).auditLogStats(); got != nil {
		t.Fatalf("empty daemon returned %v, want nil", got)
	}
	if got := (&Daemon{eventReader: logging.NewEventReader(nil, nil)}).auditLogStats(); got != nil {
		t.Fatalf("daemon with empty event reader returned %v, want nil", got)
	}
}

// #19508: event-mode security-log and flow-trace loss counters must reach
// /metrics and remain cumulative across repeated identical-config commits.
func TestDaemonAuditLogLossMetricsSurviveIdenticalCommits19508(t *testing.T) {
	dir := t.TempDir()

	oldSecPath := eventModeSecurityLogPath
	secPath := filepath.Join(dir, "security.log")
	eventModeSecurityLogPath = secPath
	t.Cleanup(func() { eventModeSecurityLogPath = oldSecPath })

	restoreTraceDir := logging.SetTraceLogDirForTest(dir)
	t.Cleanup(restoreTraceDir)

	er := logging.NewEventReader(nil, nil)
	d := &Daemon{
		daemonCtx:   context.Background(),
		eventReader: er,
	}
	t.Cleanup(func() {
		er.ReplaceLocalWriters(nil)
		d.reconcileFlowTrace(&config.Config{}, er)
	})

	// Seed a local security-log writer at secPath with 2 counted write drops,
	// then run repeated identical-config event-mode applySyslogConfig commits.
	lw, err := logging.NewLocalLogWriter(logging.LocalLogConfig{Path: secPath})
	if err != nil {
		t.Fatalf("NewLocalLogWriter: %v", err)
	}
	er.ReplaceLocalWriters([]*logging.LocalLogWriter{lw})
	_ = lw.Close()
	_ = lw.Send(logging.SyslogInfo, "dropped-1")
	_ = lw.Send(logging.SyslogInfo, "dropped-2")
	if got := lw.DroppedWrites(); got != 2 {
		t.Fatalf("premise: local writer DroppedWrites = %d, want 2", got)
	}

	secCfg := &config.Config{}
	secCfg.Security.Log.Mode = "event"
	d.applySyslogConfig(er, secCfg)
	d.applySyslogConfig(er, secCfg)

	// Install a flow-trace writer, trigger 3 counted drops + a real rotation
	// failure (non-empty blocker dir at trace.log.1), then run repeated
	// identical-config reconcileFlowTrace commits.
	traceCfg := traceOptsCfg("trace.log")
	traceCfg.Security.Flow.Traceoptions.FileSize = config.FlowTraceMinFileSize
	d.reconcileFlowTrace(traceCfg, er)
	tw := d.traceWriterPtr.Load()
	if tw == nil {
		t.Fatal("premise: reconcileFlowTrace installed nil TraceWriter")
	}
	// Force a rotation failure before closing (block .1..3 shifts & rename).
	for _, suffix := range []string{".1", ".2", ".3"} {
		blocker := filepath.Join(dir, "trace.log"+suffix)
		if err := os.MkdirAll(blocker, 0o700); err != nil {
			t.Fatalf("mkdir blocker %s: %v", blocker, err)
		}
		if err := os.WriteFile(filepath.Join(blocker, "keep"), []byte("x"), 0o600); err != nil {
			t.Fatalf("write blocker %s: %v", blocker, err)
		}
	}
	// Write enough data via HandleEvent to cross FlowTraceMinFileSize (10 KiB).
	payload := buildSessionCloseRawEventV4(
		6,
		[4]byte{10, 0, 1, 102}, [4]byte{172, 16, 80, 200},
		12345, 443,
		[4]byte{0, 0, 0, 0}, 0,
		2, 3,
	)
	for i := 0; i < 200 && tw.FailedRotations() == 0; i++ {
		er.ProcessRawEvent(payload)
		if i%25 == 24 {
			tw.SyncForTest()
		}
	}
	tw.SyncForTest()
	for _, suffix := range []string{".1", ".2", ".3"} {
		_ = os.RemoveAll(filepath.Join(dir, "trace.log"+suffix))
	}
	wantTraceRot := tw.FailedRotations()
	if wantTraceRot == 0 {
		t.Fatal("premise: failed to trigger trace rotation failure")
	}

	tw.Close()
	rec := logging.EventRecord{Type: "SESSION_CLOSE"}
	tw.HandleEvent(rec, nil)
	tw.HandleEvent(rec, nil)
	tw.HandleEvent(rec, nil)
	if got := tw.DroppedWrites(); got != 3 {
		t.Fatalf("premise: trace writer DroppedWrites = %d, want 3", got)
	}

	d.reconcileFlowTrace(traceCfg, er)
	d.reconcileFlowTrace(traceCfg, er)

	// Add 1 more drop on the post-commit trace writer to prove live + retired sum.
	tw2 := d.traceWriterPtr.Load()
	if tw2 == nil || tw2 == tw {
		t.Fatal("reconcileFlowTrace did not install a fresh TraceWriter")
	}
	tw2.Close()
	tw2.HandleEvent(rec, nil)

	body := scrapeDaemonMetrics19508(t, d)

	tracePath := filepath.Join(dir, "trace.log")
	for _, want := range []string{
		fmt.Sprintf(`xpf_audit_log_writes_dropped_total{path=%q,sink="security_log"} 2`, secPath),
		fmt.Sprintf(`xpf_audit_log_queue_drops_total{path=%q,sink="security_log"} 0`, secPath),
		fmt.Sprintf(`xpf_audit_log_rotations_failed_total{path=%q,sink="security_log"} 0`, secPath),
		fmt.Sprintf(`xpf_audit_log_writes_recovered_total{path=%q,sink="security_log"} 0`, secPath),
		fmt.Sprintf(`xpf_audit_log_writes_dropped_total{path=%q,sink="flow_trace"} 4`, tracePath),
		fmt.Sprintf(`xpf_audit_log_rotations_failed_total{path=%q,sink="flow_trace"} %d`, tracePath, wantTraceRot),
	} {
		if !strings.Contains(body, want) {
			t.Errorf("/metrics missing expected audit-log metric %q", want)
		}
	}
}

func TestDaemonFlowTraceStatsDisableReenableAndConcurrentScrape19508(t *testing.T) {
	dir := t.TempDir()
	restoreTraceDir := logging.SetTraceLogDirForTest(dir)
	t.Cleanup(restoreTraceDir)

	er := logging.NewEventReader(nil, nil)
	d := &Daemon{
		daemonCtx:   context.Background(),
		eventReader: er,
	}
	t.Cleanup(func() { d.reconcileFlowTrace(&config.Config{}, er) })

	traceCfg := traceOptsCfg("concurrent.log")
	d.reconcileFlowTrace(traceCfg, er)
	tw1 := d.traceWriterPtr.Load()
	tw1.Close()
	tw1.HandleEvent(logging.EventRecord{Type: "SESSION_CLOSE"}, nil)
	tw1.HandleEvent(logging.EventRecord{Type: "SESSION_CLOSE"}, nil)

	// Disable traceoptions: retired counts must stay visible.
	d.reconcileFlowTrace(&config.Config{}, er)
	stats := d.auditLogStats()
	if len(stats) != 1 || stats[0].Sink != logging.AuditLogSinkFlowTrace || stats[0].DroppedWrites != 2 {
		t.Fatalf("after disable: %+v, want 1 flow_trace row with DroppedWrites=2", stats)
	}

	// Re-enable and run concurrent reconcile + event dispatch + auditLogStats scrapes.
	d.reconcileFlowTrace(traceCfg, er)
	payload := buildSessionCloseRawEventV4(
		6,
		[4]byte{10, 0, 1, 102}, [4]byte{172, 16, 80, 200},
		12345, 443,
		[4]byte{0, 0, 0, 0}, 0,
		2, 3,
	)

	var wg sync.WaitGroup
	stop := make(chan struct{})
	var stopOnce sync.Once
	stopWorkers := func() {
		stopOnce.Do(func() {
			close(stop)
			wg.Wait()
		})
	}
	defer stopWorkers()

	wg.Add(2)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
				er.ProcessRawEvent(payload)
			}
		}
	}()
	go func() {
		defer wg.Done()
		prev := uint64(2)
		for {
			select {
			case <-stop:
				return
			default:
				rows := d.auditLogStats()
				if len(rows) != 1 {
					t.Errorf("concurrent auditLogStats rows = %d, want 1", len(rows))
					return
				}
				if rows[0].QueueDrops > rows[0].DroppedWrites {
					t.Errorf("QueueDrops (%d) > DroppedWrites (%d)", rows[0].QueueDrops, rows[0].DroppedWrites)
					return
				}
				if rows[0].DroppedWrites < prev {
					t.Errorf("non-monotonic auditLogStats DroppedWrites: %d < %d", rows[0].DroppedWrites, prev)
					return
				}
				prev = rows[0].DroppedWrites
			}
		}
	}()

	for i := 0; i < 6; i++ {
		d.reconcileFlowTrace(traceCfg, er)
	}
	stopWorkers()
}
