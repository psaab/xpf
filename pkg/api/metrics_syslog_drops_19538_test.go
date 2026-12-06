package api

import (
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/psaab/xpf/pkg/logging"
)

// #19538: two live syslog clients targeting the same (sink, addr, protocol)
// emitted duplicate xpf_syslog_messages_dropped_total series, causing
// Registry.Gather to fail on every scrape, incrementing
// xpf_metrics_gather_errors_total, and dropping the second client's counts
// plus all retired history.

type timeoutSyslogConn19538 struct{ net.Conn }

func (timeoutSyslogConn19538) Write([]byte) (int, error) {
	return 0, timeoutSyslogErr19538{}
}
func (timeoutSyslogConn19538) Close() error                     { return nil }
func (timeoutSyslogConn19538) SetWriteDeadline(time.Time) error { return nil }

type timeoutSyslogErr19538 struct{}

func (timeoutSyslogErr19538) Error() string   { return "i/o timeout" }
func (timeoutSyslogErr19538) Timeout() bool   { return true }
func (timeoutSyslogErr19538) Temporary() bool { return true }

type refusedSyslogConn19538 struct{ net.Conn }

func (refusedSyslogConn19538) Write([]byte) (int, error) {
	return 0, errors.New("connection refused")
}
func (refusedSyslogConn19538) Close() error                     { return nil }
func (refusedSyslogConn19538) SetWriteDeadline(time.Time) error { return nil }

func scrapeMetrics19538(t *testing.T, ts *httptest.Server) string {
	t.Helper()
	resp, err := ts.Client().Get(ts.URL)
	if err != nil {
		t.Fatalf("GET /metrics: %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200; body:\n%s", resp.StatusCode, string(body))
	}
	return string(body)
}

func TestMetricsScrapeDuplicateCollectorStreamsZeroGatherErrors19538(t *testing.T) {
	// Two live security-log clients targeting the same ("", "tcp") collector:
	// - c1 produces 1 write drop (timeout) + 2 cooldown drops.
	// - c2 produces 1 dial drop (refused + empty-addr dial failure) + 3 cooldown drops.
	c1 := logging.NewSyslogClientWithConn(timeoutSyslogConn19538{}, "tcp")
	_ = c1.Send(logging.SyslogInfo, "c1 write")
	_ = c1.Send(logging.SyslogInfo, "c1 cooldown 1")
	_ = c1.Send(logging.SyslogInfo, "c1 cooldown 2")

	c2 := logging.NewSyslogClientWithConn(refusedSyslogConn19538{}, "tcp")
	_ = c2.Send(logging.SyslogInfo, "c2 dial")
	_ = c2.Send(logging.SyslogInfo, "c2 cooldown 1")
	_ = c2.Send(logging.SyslogInfo, "c2 cooldown 2")
	_ = c2.Send(logging.SyslogInfo, "c2 cooldown 3")

	if c1.DroppedWrites() != 1 || c1.DroppedCooldown() != 2 {
		t.Fatalf("premise c1: writes=%d dials=%d cooldown=%d", c1.DroppedWrites(), c1.DroppedDials(), c1.DroppedCooldown())
	}
	if c2.DroppedDials() != 1 || c2.DroppedCooldown() != 3 {
		t.Fatalf("premise c2: writes=%d dials=%d cooldown=%d", c2.DroppedWrites(), c2.DroppedDials(), c2.DroppedCooldown())
	}

	er := &logging.EventReader{}
	er.SetSyslogClients([]*logging.SyslogClient{c1, c2})
	t.Cleanup(func() { er.ReplaceSyslogClients(nil) })

	collector := newCollector(&Server{
		syslogDropsFn: er.SyslogDropStats,
	})
	ts := httptest.NewServer(newMetricsHandler(collector, 5*time.Second))
	defer ts.Close()

	// Two scrapes through newMetricsHandler (gatherCountingGatherer): zero errors.
	for i := 0; i < 2; i++ {
		body := scrapeMetrics19538(t, ts)
		if n := collector.gatherErrors.Load(); n != 0 {
			t.Fatalf("scrape %d: gatherErrors = %d, want 0 (duplicate syslog drop series); body:\n%s", i+1, n, body)
		}
		if !strings.Contains(body, "xpf_metrics_gather_errors_total 0") {
			t.Fatalf("scrape %d: missing xpf_metrics_gather_errors_total 0; body:\n%s", i+1, body)
		}
	}

	// PedanticRegistry also verifies uniqueness and exact summed values.
	got := syslogDropSeries9165(t, gather9165(t, collector))
	if got["addr=,protocol=tcp,reason=write,sink=security"] != 1 {
		t.Errorf("write = %v, want 1; all=%v", got["addr=,protocol=tcp,reason=write,sink=security"], got)
	}
	if got["addr=,protocol=tcp,reason=dial,sink=security"] != 1 {
		t.Errorf("dial = %v, want 1; all=%v", got["addr=,protocol=tcp,reason=dial,sink=security"], got)
	}
	if got["addr=,protocol=tcp,reason=cooldown,sink=security"] != 5 {
		t.Errorf("cooldown = %v, want 5; all=%v", got["addr=,protocol=tcp,reason=cooldown,sink=security"], got)
	}

	// Replace both clients with two fresh clients to the same collector and
	// drive new drops: retired history must stay visible with zero gather errors.
	c3 := logging.NewSyslogClientWithConn(timeoutSyslogConn19538{}, "tcp")
	_ = c3.Send(logging.SyslogInfo, "c3 write")
	c4 := logging.NewSyslogClientWithConn(refusedSyslogConn19538{}, "tcp")
	_ = c4.Send(logging.SyslogInfo, "c4 dial")
	_ = c4.Send(logging.SyslogInfo, "c4 cooldown")
	er.ReplaceSyslogClients([]*logging.SyslogClient{c3, c4})

	body := scrapeMetrics19538(t, ts)
	if n := collector.gatherErrors.Load(); n != 0 {
		t.Fatalf("post-rebuild scrape: gatherErrors = %d, want 0; body:\n%s", n, body)
	}
	got = syslogDropSeries9165(t, gather9165(t, collector))
	if got["addr=,protocol=tcp,reason=write,sink=security"] != 2 {
		t.Errorf("post-rebuild write = %v, want 2; all=%v", got["addr=,protocol=tcp,reason=write,sink=security"], got)
	}
	if got["addr=,protocol=tcp,reason=dial,sink=security"] != 2 {
		t.Errorf("post-rebuild dial = %v, want 2; all=%v", got["addr=,protocol=tcp,reason=dial,sink=security"], got)
	}
	if got["addr=,protocol=tcp,reason=cooldown,sink=security"] != 6 {
		t.Errorf("post-rebuild cooldown = %v, want 6; all=%v", got["addr=,protocol=tcp,reason=cooldown,sink=security"], got)
	}
}

func TestMetricsScrapeSystemSlogHandlerDuplicateCollectorZeroGatherErrors19538(t *testing.T) {
	c1 := logging.NewSyslogClientWithConn(refusedSyslogConn19538{}, "udp")
	c2 := logging.NewSyslogClientWithConn(refusedSyslogConn19538{}, "udp")
	_ = c1.Send(logging.SyslogInfo, "sys 1")
	_ = c2.Send(logging.SyslogInfo, "sys 2a")
	_ = c2.Send(logging.SyslogInfo, "sys 2b")

	h := logging.NewSyslogSlogHandler(slog.NewTextHandler(io.Discard, nil))
	t.Cleanup(h.Close)
	h.SetClients([]*logging.SyslogClient{c1, c2})

	collector := newCollector(&Server{
		syslogDropsFn: h.SyslogDropStats,
	})
	ts := httptest.NewServer(newMetricsHandler(collector, 5*time.Second))
	defer ts.Close()

	_ = scrapeMetrics19538(t, ts)
	if n := collector.gatherErrors.Load(); n != 0 {
		t.Fatalf("system handler scrape: gatherErrors = %d, want 0", n)
	}
	got := syslogDropSeries9165(t, gather9165(t, collector))
	if got["addr=,protocol=udp,reason=write,sink=system"] != 3 {
		t.Fatalf("system write = %v, want 3; all=%v", got["addr=,protocol=udp,reason=write,sink=system"], got)
	}

	// Rebuild with two fresh system clients and verify retired totals remain.
	c3 := logging.NewSyslogClientWithConn(refusedSyslogConn19538{}, "udp")
	c4 := logging.NewSyslogClientWithConn(refusedSyslogConn19538{}, "udp")
	_ = c4.Send(logging.SyslogInfo, "sys 4")
	h.SetClients([]*logging.SyslogClient{c3, c4})

	_ = scrapeMetrics19538(t, ts)
	if n := collector.gatherErrors.Load(); n != 0 {
		t.Fatalf("system handler post-rebuild scrape: gatherErrors = %d, want 0", n)
	}
	got = syslogDropSeries9165(t, gather9165(t, collector))
	if got["addr=,protocol=udp,reason=write,sink=system"] != 4 {
		t.Fatalf("system post-rebuild write = %v, want 4; all=%v", got["addr=,protocol=udp,reason=write,sink=system"], got)
	}
}

// Defensive aggregation in collectSyslogDrops itself: even if syslogDropsFn
// returns duplicate rows (including an empty sink that normalizes to
// "security"), Registry.Gather must succeed with zero gather errors and summed
// counter values.
func TestCollectSyslogDropsDefensivelyAggregatesDuplicateRows19538(t *testing.T) {
	collector := collectorWithSyslogDrops9165([]logging.SyslogDropStat{
		{Sink: "", RemoteAddr: "10.0.0.9:514", Protocol: "tcp", Writes: 2, Dials: 1, Cooldown: 3},
		{Sink: "security", RemoteAddr: "10.0.0.9:514", Protocol: "tcp", Writes: 5, Dials: 4, Cooldown: 6},
		{Sink: "system", RemoteAddr: "10.0.0.9:514", Protocol: "udp", Writes: 7},
		{Sink: "system", RemoteAddr: "10.0.0.9:514", Protocol: "udp", Writes: 8},
	})

	reg := prometheus.NewPedanticRegistry()
	if err := reg.Register(collector); err != nil {
		t.Fatalf("register: %v", err)
	}
	mfs, err := reg.Gather()
	if err != nil {
		t.Fatalf("gather failed on duplicate input rows: %v", err)
	}
	got := syslogDropSeries9165(t, mfs)
	if got["addr=10.0.0.9:514,protocol=tcp,reason=write,sink=security"] != 7 {
		t.Errorf("security write = %v, want 7; all=%v", got["addr=10.0.0.9:514,protocol=tcp,reason=write,sink=security"], got)
	}
	if got["addr=10.0.0.9:514,protocol=tcp,reason=dial,sink=security"] != 5 {
		t.Errorf("security dial = %v, want 5; all=%v", got["addr=10.0.0.9:514,protocol=tcp,reason=dial,sink=security"], got)
	}
	if got["addr=10.0.0.9:514,protocol=tcp,reason=cooldown,sink=security"] != 9 {
		t.Errorf("security cooldown = %v, want 9; all=%v", got["addr=10.0.0.9:514,protocol=tcp,reason=cooldown,sink=security"], got)
	}
	if got["addr=10.0.0.9:514,protocol=udp,reason=write,sink=system"] != 15 {
		t.Errorf("system write = %v, want 15; all=%v", got["addr=10.0.0.9:514,protocol=udp,reason=write,sink=system"], got)
	}

	ts := httptest.NewServer(newMetricsHandler(collector, 5*time.Second))
	defer ts.Close()
	_ = scrapeMetrics19538(t, ts)
	if n := collector.gatherErrors.Load(); n != 0 {
		t.Fatalf("gatherErrors = %d, want 0", n)
	}
}
