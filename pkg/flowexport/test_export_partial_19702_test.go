package flowexport

import (
	"errors"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

type scriptedWriteConn struct {
	mu      sync.Mutex
	results []error
	writes  int
}

func (c *scriptedWriteConn) Write(b []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	idx := c.writes
	c.writes++
	if idx < len(c.results) && c.results[idx] != nil {
		return 0, c.results[idx]
	}
	return len(b), nil
}
func (c *scriptedWriteConn) Read([]byte) (int, error)         { return 0, nil }
func (c *scriptedWriteConn) Close() error                     { return nil }
func (c *scriptedWriteConn) LocalAddr() net.Addr              { return nil }
func (c *scriptedWriteConn) RemoteAddr() net.Addr             { return nil }
func (c *scriptedWriteConn) SetDeadline(time.Time) error      { return nil }
func (c *scriptedWriteConn) SetReadDeadline(time.Time) error  { return nil }
func (c *scriptedWriteConn) SetWriteDeadline(time.Time) error { return nil }

func newScriptedCollectorConns(entries []struct {
	addr    string
	conn    net.Conn
	backoff bool
}) *collectorConns {
	cc := &collectorConns{conns: make([]*collectorConn, 0, len(entries))}
	for _, e := range entries {
		c := &collectorConn{
			addr:    e.addr,
			conn:    e.conn,
			healthy: !e.backoff,
		}
		if e.backoff {
			c.nextRetryAt = time.Now().Add(time.Minute)
		}
		cc.conns = append(cc.conns, c)
	}
	return cc
}

// TestTestExportPartialBackoffAndTemplateFailure_19702 pins #19702:
//  1. A two-collector group with one healthy target and one target in unhealthy
//     write backoff must report Sent=false, Partial=true, Status="partial" with
//     per-target skipped/sent details (never full Sent=true / status=sent).
//  2. A template-only write failure followed by a data write success must never
//     report full Sent=true.
//
// Applies symmetrically to both IPFIXExporter and NetFlow v9 Exporter.
func TestTestExportPartialBackoffAndTemplateFailure_19702(t *testing.T) {
	t.Run("ipfix_one_healthy_one_backed_off", func(t *testing.T) {
		okConn := &scriptedWriteConn{}
		skipConn := &scriptedWriteConn{}
		e := &IPFIXExporter{
			cfg:         &ExportConfig{InstanceName: "inst1", TemplateName: "tmpl1"},
			sourceID:    1,
			templateSet: encodeIPFIXTemplateSetDir(false),
		}
		e.conns = newScriptedCollectorConns([]struct {
			addr    string
			conn    net.Conn
			backoff bool
		}{
			{addr: "192.0.2.1:4739", conn: okConn},
			{addr: "192.0.2.2:4739", conn: skipConn, backoff: true},
		})

		res := e.TestExport()
		if res.Sent {
			t.Fatalf("expected Sent=false when one collector is in backoff, got %+v", res)
		}
		if !res.Partial || res.EffectiveStatus() != "partial" {
			t.Fatalf("expected partial status, got %+v", res)
		}
		if res.Collectors != 2 || len(res.Targets) != 2 {
			t.Fatalf("expected 2 targets, got collectors=%d targets=%+v", res.Collectors, res.Targets)
		}
		if !res.Targets[0].TemplateSent || !res.Targets[0].DataSent || res.Targets[0].Skipped {
			t.Fatalf("target[0] = %+v, want full delivery", res.Targets[0])
		}
		if res.Targets[1].TemplateSent || res.Targets[1].DataSent || !res.Targets[1].Skipped {
			t.Fatalf("target[1] = %+v, want skipped", res.Targets[1])
		}
		line := FormatTestExportResultLine(res)
		if !strings.Contains(line, "status=partial") {
			t.Fatalf("formatted line = %q, want status=partial", line)
		}
	})

	t.Run("netflow_v9_one_healthy_one_backed_off", func(t *testing.T) {
		okConn := &scriptedWriteConn{}
		skipConn := &scriptedWriteConn{}
		f4 := buildTemplateFieldsV4(V9TemplateOptions{})
		f6 := buildTemplateFieldsV6(V9TemplateOptions{})
		e := &Exporter{
			cfg:             &ExportConfig{InstanceName: "inst1", TemplateName: "tmpl1"},
			sourceID:        1,
			fieldsV4:        f4,
			fieldsV6:        f6,
			recSizeV4:       recordSize(f4),
			recSizeV6:       recordSize(f6),
			templateFlowSet: encodeTemplateFlowSet(V9TemplateOptions{}),
		}
		e.conns = newScriptedCollectorConns([]struct {
			addr    string
			conn    net.Conn
			backoff bool
		}{
			{addr: "192.0.2.1:2055", conn: okConn},
			{addr: "192.0.2.2:2055", conn: skipConn, backoff: true},
		})

		res := e.TestExport()
		if res.Sent || !res.Partial || res.EffectiveStatus() != "partial" {
			t.Fatalf("v9 partial backoff result = %+v, want Sent=false Partial=true", res)
		}
		if !res.Targets[1].Skipped {
			t.Fatalf("v9 target[1] = %+v, want Skipped=true", res.Targets[1])
		}
	})

	t.Run("ipfix_template_failure_not_reported_sent", func(t *testing.T) {
		tmplFailConn := &scriptedWriteConn{results: []error{errors.New("ECONNREFUSED"), nil}}
		e := &IPFIXExporter{
			cfg:         &ExportConfig{InstanceName: "inst1"},
			sourceID:    1,
			templateSet: encodeIPFIXTemplateSetDir(false),
		}
		e.conns = newScriptedCollectorConns([]struct {
			addr    string
			conn    net.Conn
			backoff bool
		}{
			{addr: "192.0.2.9:4739", conn: tmplFailConn},
		})

		res := e.TestExport()
		if res.Sent || res.EffectiveStatus() == "sent" {
			t.Fatalf("template failure must never report Sent=true: %+v", res)
		}
		if len(res.Targets) != 1 || res.Targets[0].TemplateSent {
			t.Fatalf("expected target[0].TemplateSent=false, got %+v", res.Targets)
		}
	})

	t.Run("finalize_template_only_failure_marks_partial", func(t *testing.T) {
		res := TestExportResult{Protocol: "ipfix", Family: "inet", Collectors: 1}
		finalizeTestExportResult(&res, []TestExportTargetResult{
			{Collector: "192.0.2.9:4739", TemplateSent: false, DataSent: true, Error: "template write failed"},
		})
		if res.Sent || !res.Partial || res.EffectiveStatus() != "partial" {
			t.Fatalf("template-only failure = %+v, want Sent=false Partial=true Status=partial", res)
		}
	})
}
