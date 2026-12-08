package logging

import (
	"context"
	"encoding/binary"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"log/slog"
)

// eventreader_nonblocking_19376_test.go — #19376.
//
// EventReader.logEvent previously emitted one slog.Info("firewall event", ...)
// record per logged dataplane event synchronously on the shared EventStream
// reader goroutine (which also processes HA session deltas). At default
// production LevelInfo, every default-deny/screen/filter/session hit wrote
// synchronously to the base slog handler (os.Stderr -> journald) and, when
// `system syslog host` clients were configured, ran fromSyslogWriter() and
// pushed dataplane events into each system client's 128-deep queue shared with
// daemon WARN/ERROR logs.
//
// Fix: gate EventReader.logEvent's generic "firewall event" slog line behind
// slog.LevelDebug (skipping formatting and dispatch when Debug is disabled),
// while keeping all dedicated dataplane sinks (EventBuffer, callbacks,
// `security log stream` clients, and event-mode LocalLogWriter) intact and
// preserving the #14612/#4796/#4914 contracts when Debug is enabled.
//
// RED on revert (emitting at LevelInfo):
//   - TestEventReaderNeverBlocksStalledBaseHandlerAtInfoLevel19376 blocks in
//     blockingBaseHandler19376.Handle and hits the test timeout (and records
//     non-zero Handle calls).
//   - TestEventReaderDedicatedSinksAndSystemControlAtInfoLevel19376 observes
//     Info-level "firewall event" records at both the base handler and the
//     `system syslog host` collector.

type blockingBaseHandler19376 struct {
	minLevel    slog.Level
	calls       atomic.Int64
	enteredOnce sync.Once
	entered     chan struct{}
	releaseOnce sync.Once
	release     chan struct{}
}

func newBlockingBaseHandler19376(minLevel slog.Level) *blockingBaseHandler19376 {
	return &blockingBaseHandler19376{
		minLevel: minLevel,
		entered:  make(chan struct{}),
		release:  make(chan struct{}),
	}
}

func (h *blockingBaseHandler19376) unblock() {
	h.releaseOnce.Do(func() { close(h.release) })
}

func (h *blockingBaseHandler19376) Enabled(_ context.Context, level slog.Level) bool {
	return level >= h.minLevel
}

func (h *blockingBaseHandler19376) Handle(_ context.Context, _ slog.Record) error {
	h.calls.Add(1)
	h.enteredOnce.Do(func() { close(h.entered) })
	<-h.release
	return nil
}

func (h *blockingBaseHandler19376) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h *blockingBaseHandler19376) WithGroup(string) slog.Handler      { return h }

type capturedRecord19376 struct {
	level slog.Level
	msg   string
	attrs map[string]string
}

type recordingHandler19376 struct {
	minLevel slog.Level
	mu       sync.Mutex
	records  []capturedRecord19376
}

func (h *recordingHandler19376) Enabled(_ context.Context, level slog.Level) bool {
	return level >= h.minLevel
}

func (h *recordingHandler19376) Handle(_ context.Context, r slog.Record) error {
	attrs := make(map[string]string, r.NumAttrs())
	r.Attrs(func(a slog.Attr) bool {
		attrs[a.Key] = a.Value.String()
		return true
	})
	h.mu.Lock()
	h.records = append(h.records, capturedRecord19376{
		level: r.Level,
		msg:   r.Message,
		attrs: attrs,
	})
	h.mu.Unlock()
	return nil
}

func (h *recordingHandler19376) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h *recordingHandler19376) WithGroup(string) slog.Handler      { return h }

func (h *recordingHandler19376) snapshot() []capturedRecord19376 {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]capturedRecord19376, len(h.records))
	copy(out, h.records)
	return out
}

func rawEventFrame19376(eventType, action uint8, policyOrScreen, ruleID, termID uint32, logSyslog uint8) []byte {
	data := make([]byte, rawEventWireSize)
	binary.LittleEndian.PutUint64(data[0:8], 1_700_000_000_000_000_000)
	copy(data[8:12], net.ParseIP("198.51.100.10").To4())
	copy(data[24:28], net.ParseIP("203.0.113.20").To4())
	binary.BigEndian.PutUint16(data[40:42], 44000)
	binary.BigEndian.PutUint16(data[42:44], 443)
	binary.LittleEndian.PutUint16(data[48:50], 1)
	binary.LittleEndian.PutUint16(data[50:52], 2)
	data[52] = eventType
	data[53] = 6 // TCP
	data[54] = action
	data[55] = addrFamilyInet
	data[rawEventLogSyslogOffset] = logSyslog
	switch eventType {
	case eventTypeSessionClose:
		data[134] = closeReasonTCPFIN
		binary.LittleEndian.PutUint32(data[rawEventPolicyCloseOffset:rawEventPolicyCloseOffset+4], policyOrScreen)
	case eventTypeFilterLog:
		binary.LittleEndian.PutUint32(data[56:60], ruleID)
		binary.LittleEndian.PutUint32(data[60:64], termID)
	default:
		binary.LittleEndian.PutUint32(data[44:48], policyOrScreen)
	}
	return data
}

func drainCapturedWrites19376(ch chan []byte) []string {
	var out []string
	for {
		select {
		case frame := <-ch:
			out = append(out, string(frame))
		default:
			return out
		}
	}
}

func TestEventReaderNeverBlocksStalledBaseHandlerAtInfoLevel19376(t *testing.T) {
	frames := [][]byte{
		rawEventFrame19376(eventTypePolicyDeny, actionDeny, 7, 0, 0, 0),
		rawEventFrame19376(eventTypeScreenDrop, actionDeny, 1, 0, 0, 0),
		rawEventFrame19376(eventTypeFilterLog, actionDeny, 0, 1, 2, 0),
		rawEventFrame19376(eventTypeSessionOpen, actionPermit, 11, 0, 0, 1),
		rawEventFrame19376(eventTypeSessionClose, actionDeny, 11, 0, 0, 1),
	}
	const rounds = 10
	wantTotal := len(frames) * rounds

	t.Run("direct_blocking_base_handler", func(t *testing.T) {
		base := newBlockingBaseHandler19376(slog.LevelInfo)
		t.Cleanup(base.unblock)
		withSlogDefault(t, base)

		buf := NewEventBuffer(wantTotal + 8)
		reader := NewEventReader(nil, buf)

		done := make(chan bool, 1)
		go func() {
			allOK := true
			for range rounds {
				for _, f := range frames {
					if !reader.ProcessRawEvent(f) {
						allOK = false
					}
				}
			}
			done <- allOK
		}()

		select {
		case ok := <-done:
			if !ok {
				t.Fatal("ProcessRawEvent rejected a valid fixture frame")
			}
		case <-time.After(time.Second):
			base.unblock()
			<-done
			t.Fatal("ProcessRawEvent blocked on stalled LevelInfo base slog.Handler (#19376)")
		}

		if got := base.calls.Load(); got != 0 {
			t.Fatalf("base slog.Handler received %d Info-level writes from EventReader, want 0 (#19376)", got)
		}
		if got := len(buf.Latest(wantTotal + 8)); got != wantTotal {
			t.Fatalf("EventBuffer stored %d records, want %d", got, wantTotal)
		}
	})

	t.Run("syslog_slog_handler_with_system_client", func(t *testing.T) {
		base := newBlockingBaseHandler19376(slog.LevelInfo)
		t.Cleanup(base.unblock)

		sysConn := &captureSyslogEventConn11697{writes: make(chan []byte, wantTotal+8)}
		sysClient := NewSyslogClientWithConn(sysConn, "tcp")
		sysClient.MinSeverity = 0 // `any any`
		handler := NewSyslogSlogHandler(base)
		handler.SetClients([]*SyslogClient{sysClient})
		withSlogDefault(t, handler)

		buf := NewEventBuffer(wantTotal + 8)
		reader := NewEventReader(nil, buf)

		done := make(chan bool, 1)
		go func() {
			allOK := true
			for range rounds {
				for _, f := range frames {
					if !reader.ProcessRawEvent(f) {
						allOK = false
					}
				}
			}
			done <- allOK
		}()

		select {
		case ok := <-done:
			if !ok {
				t.Fatal("ProcessRawEvent rejected a valid fixture frame")
			}
		case <-time.After(time.Second):
			base.unblock()
			<-done
			t.Fatal("ProcessRawEvent blocked on stalled SyslogSlogHandler base at LevelInfo (#19376)")
		}

		handler.ShutdownTimeout(2 * time.Second)
		if got := base.calls.Load(); got != 0 {
			t.Fatalf("SyslogSlogHandler base received %d writes at LevelInfo, want 0 (#19376)", got)
		}
		if sysFrames := drainCapturedWrites19376(sysConn.writes); len(sysFrames) != 0 {
			t.Fatalf("system syslog host received %d dataplane frames at default LevelInfo, want 0 (#19376): %q",
				len(sysFrames), sysFrames[0])
		}
		if got := len(buf.Latest(wantTotal + 8)); got != wantTotal {
			t.Fatalf("EventBuffer stored %d records, want %d", got, wantTotal)
		}
	})
}

func TestEventReaderDedicatedSinksAndSystemControlAtInfoLevel19376(t *testing.T) {
	base := &recordingHandler19376{minLevel: slog.LevelInfo}
	sysConn := &captureSyslogEventConn11697{writes: make(chan []byte, 32)}
	sysClient := NewSyslogClientWithConn(sysConn, "tcp")
	sysClient.MinSeverity = 0 // `any any`

	handler := NewSyslogSlogHandler(base)
	handler.SetClients([]*SyslogClient{sysClient})
	withSlogDefault(t, handler)

	streamConn := &captureSyslogEventConn11697{writes: make(chan []byte, 32)}
	streamClient := NewSyslogClientWithConn(streamConn, "tcp")
	streamClient.Format = "structured"
	t.Cleanup(func() { _ = streamClient.Close() })

	logPath := filepath.Join(t.TempDir(), "security.log")
	localWriter, err := NewLocalLogWriter(LocalLogConfig{Path: logPath})
	if err != nil {
		t.Fatalf("NewLocalLogWriter: %v", err)
	}
	t.Cleanup(func() { _ = localWriter.Close() })

	buf := NewEventBuffer(32)
	reader := NewEventReader(nil, buf)
	reader.SetZoneNames(map[uint32]string{1: "trust", 2: "untrust"})
	reader.SetPolicyNames(map[uint32]string{7: "deny-default", 11: "allow-web"})
	reader.SetSyslogClients([]*SyslogClient{streamClient})
	reader.SetLocalWriters([]*LocalLogWriter{localWriter})
	// #6859/#14612: only filter 2 term 5 carries `then syslog`; term 4 is `then log`-only.
	reader.SetFilterTermSyslog(map[uint64]bool{FilterTermSyslogKey(2, 5): true})

	var cbCount atomic.Int64
	reader.AddCallback(func(EventRecord, []byte) { cbCount.Add(1) })

	inputs := [][]byte{
		rawEventFrame19376(eventTypePolicyDeny, actionDeny, 7, 0, 0, 0),
		rawEventFrame19376(eventTypeScreenDrop, actionDeny, 1, 0, 0, 0),
		rawEventFrame19376(eventTypeSessionOpen, actionPermit, 11, 0, 0, 1),
		rawEventFrame19376(eventTypeSessionClose, actionDeny, 11, 0, 0, 1),
		rawEventFrame19376(eventTypeFilterLog, actionDeny, 0, 2, 4, 0), // then log only
		rawEventFrame19376(eventTypeFilterLog, actionDeny, 0, 2, 5, 0), // then syslog
	}
	for i, f := range inputs {
		if !reader.ProcessRawEvent(f) {
			t.Fatalf("ProcessRawEvent[%d] returned false", i)
		}
	}

	// Positive control: ordinary daemon logs MUST still reach both the base
	// handler and the `system syslog host` client.
	slog.Warn("daemon warning control 19376", "component", "test")

	handler.ShutdownTimeout(2 * time.Second)
	_ = streamClient.CloseTimeout(2 * time.Second)
	if err := localWriter.Close(); err != nil {
		t.Fatalf("localWriter.Close: %v", err)
	}

	baseRecs := base.snapshot()
	if len(baseRecs) != 1 || baseRecs[0].msg != "daemon warning control 19376" {
		t.Fatalf("base handler records = %+v, want only the 1 daemon warning (#19376)", baseRecs)
	}

	sysFrames := drainCapturedWrites19376(sysConn.writes)
	if len(sysFrames) != 1 || !strings.Contains(sysFrames[0], "daemon warning control 19376") {
		t.Fatalf("system syslog frames = %q, want only the 1 daemon warning (#19376)", sysFrames)
	}

	if got := cbCount.Load(); got != int64(len(inputs)) {
		t.Fatalf("callback count = %d, want %d", got, len(inputs))
	}
	if got := len(buf.Latest(32)); got != len(inputs) {
		t.Fatalf("EventBuffer count = %d, want %d", got, len(inputs))
	}

	streamFrames := drainCapturedWrites19376(streamConn.writes)
	if len(streamFrames) != 5 {
		t.Fatalf("security log stream received %d frames, want 5 (all except then-log-only term 4): %q",
			len(streamFrames), streamFrames)
	}
	for _, sf := range streamFrames {
		if strings.Contains(sf, "term=4") {
			t.Fatalf("then-log-only FILTER_LOG term 4 leaked to security log stream (#6859): %q", sf)
		}
	}

	rawLocal, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read local security.log: %v", err)
	}
	localLines := strings.Split(strings.TrimSpace(string(rawLocal)), "\n")
	if len(localLines) != len(inputs) {
		t.Fatalf("event-mode local log wrote %d lines, want %d:\n%s", len(localLines), len(inputs), string(rawLocal))
	}
}

func TestEventReaderDebugSlogPreservesFieldsAndFilterGate19376(t *testing.T) {
	base := &recordingHandler19376{minLevel: slog.LevelDebug}

	infoConn := &captureSyslogEventConn11697{writes: make(chan []byte, 32)}
	infoClient := NewSyslogClientWithConn(infoConn, "tcp")
	infoClient.MinSeverity = SyslogInfo // `system syslog host ... any info`

	anyConn := &captureSyslogEventConn11697{writes: make(chan []byte, 32)}
	anyClient := NewSyslogClientWithConn(anyConn, "tcp")
	anyClient.MinSeverity = 0 // `system syslog host ... any any`

	handler := NewSyslogSlogHandler(base)
	handler.SetClients([]*SyslogClient{infoClient, anyClient})
	withSlogDefault(t, handler)

	reader := NewEventReader(nil, NewEventBuffer(32))
	reader.SetZoneNames(map[uint32]string{1: "trust", 2: "untrust"})
	reader.SetFilterTermSyslog(map[uint64]bool{FilterTermSyslogKey(1, 2): true})

	inputs := [][]byte{
		rawEventFrame19376(eventTypePolicyDeny, actionDeny, 7, 0, 0, 0),
		rawEventFrame19376(eventTypeScreenDrop, actionDeny, 1, 0, 0, 0),
		rawEventFrame19376(eventTypeSessionClose, actionDeny, 99, 0, 0, 1),
		rawEventFrame19376(eventTypeFilterLog, actionDeny, 0, 1, 1, 0), // then log only (#14612)
		rawEventFrame19376(eventTypeFilterLog, actionDeny, 0, 1, 2, 0), // then syslog
	}
	for i, f := range inputs {
		if !reader.ProcessRawEvent(f) {
			t.Fatalf("ProcessRawEvent[%d] returned false", i)
		}
	}
	slog.Warn("daemon warn debug control 19376")

	handler.ShutdownTimeout(2 * time.Second)

	baseRecs := base.snapshot()
	if len(baseRecs) != len(inputs)+1 {
		t.Fatalf("base handler under LevelDebug got %d records, want %d", len(baseRecs), len(inputs)+1)
	}
	sawClose := false
	for _, r := range baseRecs {
		if r.msg != "firewall event" {
			continue
		}
		if r.level != slog.LevelDebug {
			t.Fatalf("firewall event emitted at level %v, want DEBUG (#19376)", r.level)
		}
		if r.attrs["type"] == "SESSION_CLOSE" {
			sawClose = true
			if r.attrs["policy_id"] != "99" {
				t.Fatalf("SESSION_CLOSE policy_id = %q, want 99 (#4796)", r.attrs["policy_id"])
			}
			if _, hasAction := r.attrs["action"]; hasAction {
				t.Fatalf("SESSION_CLOSE debug record unexpectedly carries action=%q (#4914)", r.attrs["action"])
			}
			if r.attrs["reason"] != "TCP FIN" {
				t.Fatalf("SESSION_CLOSE reason = %q, want TCP FIN (#4914)", r.attrs["reason"])
			}
		}
	}
	if !sawClose {
		t.Fatal("missing SESSION_CLOSE debug record")
	}

	// Even when --debug is active, an `any info` system syslog host MUST NOT
	// receive Debug-level dataplane firewall events; only the daemon Warn arrives.
	infoFrames := drainCapturedWrites19376(infoConn.writes)
	if len(infoFrames) != 1 || !strings.Contains(infoFrames[0], "daemon warn debug control 19376") {
		t.Fatalf("`any info` system syslog received %q, want only the 1 daemon warning", infoFrames)
	}

	// Under --debug, an `any any` system syslog host receives non-suppressed
	// dataplane debug records + daemon warning, while `then log`-only
	// FILTER_LOG (1,1) stays withheld (#14612).
	anyFrames := drainCapturedWrites19376(anyConn.writes)
	if len(anyFrames) != 5 {
		t.Fatalf("`any any` system syslog received %d frames, want 5 (4 allowed events + 1 warn): %q",
			len(anyFrames), anyFrames)
	}
	filterCount := 0
	for _, f := range anyFrames {
		if strings.Contains(f, "type=FILTER_LOG") {
			filterCount++
		}
	}
	if filterCount != 1 {
		t.Fatalf("`any any` system syslog received %d FILTER_LOG frames, want 1 (term 1 suppressed, term 2 allowed, #14612)", filterCount)
	}
}
