package daemon

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/frr"
	"golang.org/x/sync/semaphore"
)

type capturedLog19137 struct {
	level slog.Level
	msg   string
	attrs map[string]any
}

type captureSlogHandler19137 struct {
	mu      sync.Mutex
	records []capturedLog19137
}

func (h *captureSlogHandler19137) Enabled(_ context.Context, _ slog.Level) bool { return true }

func (h *captureSlogHandler19137) Handle(_ context.Context, r slog.Record) error {
	attrs := make(map[string]any, r.NumAttrs())
	r.Attrs(func(a slog.Attr) bool {
		attrs[a.Key] = a.Value.Any()
		return true
	})
	h.mu.Lock()
	h.records = append(h.records, capturedLog19137{
		level: r.Level,
		msg:   r.Message,
		attrs: attrs,
	})
	h.mu.Unlock()
	return nil
}

func (h *captureSlogHandler19137) WithAttrs(_ []slog.Attr) slog.Handler { return h }
func (h *captureSlogHandler19137) WithGroup(_ string) slog.Handler      { return h }

func (h *captureSlogHandler19137) countLevel(lvl slog.Level) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	n := 0
	for _, r := range h.records {
		if r.level == lvl {
			n++
		}
	}
	return n
}

func (h *captureSlogHandler19137) filter(lvl slog.Level, msg string) []capturedLog19137 {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []capturedLog19137
	for _, r := range h.records {
		if r.level == lvl && r.msg == msg {
			out = append(out, r)
		}
	}
	return out
}

func installDaemonLogCapture19137(t *testing.T) *captureSlogHandler19137 {
	t.Helper()
	h := &captureSlogHandler19137{}
	prev := slog.Default()
	slog.SetDefault(slog.New(h))
	t.Cleanup(func() { slog.SetDefault(prev) })
	return h
}

type switchableFRRExec19137 struct {
	mu          sync.Mutex
	primaryCall int
	primaryFail bool
	vtyshErr    error
	vtyshOut    []byte
}

func (e *switchableFRRExec19137) Vtysh(context.Context, string) (string, error) { return "", nil }

func (e *switchableFRRExec19137) FrrReloadPy(context.Context, string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.primaryCall++
	if !e.primaryFail {
		return nil
	}
	return fmt.Errorf("2026-12-03 15:00:%02d,321 ERROR: frr-reload.py failed", e.primaryCall%60)
}

func (e *switchableFRRExec19137) FrrReloadPyTest(context.Context, string) error {
	return errors.New("frr-reload.py --test: diff remains")
}

func (e *switchableFRRExec19137) VtyshLoad(context.Context, string) ([]byte, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.vtyshOut, e.vtyshErr
}

func (e *switchableFRRExec19137) VtyshLoadDaemon(context.Context, string, string) ([]byte, error) {
	return nil, nil
}

func (e *switchableFRRExec19137) VtyshDaemon(context.Context, string, string) ([]byte, error) {
	return nil, nil
}

func (e *switchableFRRExec19137) VtyshStream(context.Context, string) (io.ReadCloser, func() error, error) {
	return io.NopCloser(strings.NewReader("")), func() error { return nil }, nil
}

// TestIPMonHardFRRReloadFailureLogRateLimited19137 verifies #19137 end-to-end
// through actuateRouteOverlayLocked + a real frr.Manager:
//   - first hard failure emits 1 ipmon WARN and 1 frr WARN (never a duplicate
//     "failed to apply FRR config" or "falling back to additive" WARN);
//   - 19 consecutive retries inside the 60s window emit 0 additional WARNs at
//     BOTH layers (even with varying per-tick frr-reload.py timestamps);
//   - after 60s, a periodic WARN logs with failed_attempts=21, suppressed=19;
//   - a failure class change emits WARN immediately;
//   - recovery emits 1 INFO per layer and resets cleanly so the next fresh
//     failure logs WARN immediately again.
func TestIPMonHardFRRReloadFailureLogRateLimited19137(t *testing.T) {
	logs := installDaemonLogCapture19137(t)

	exec := &switchableFRRExec19137{
		primaryFail: true,
		vtyshErr:    errors.New("exit status 1"),
		vtyshOut:    []byte("Exiting: failed to connect to any daemons.\n"),
	}
	var clockMu sync.Mutex
	curTime := time.Date(2026, 12, 3, 15, 0, 0, 0, time.UTC)

	dp := &fakeOverlayDP{}
	d := &Daemon{
		applySem: semaphore.NewWeighted(1),
		frr:      frr.NewForTest(filepath.Join(t.TempDir(), "frr.conf"), exec),
		ipmon:    failedIPMonEngine(t),
		ipmonNowFn: func() time.Time {
			clockMu.Lock()
			defer clockMu.Unlock()
			return curTime
		},
	}
	d.setDataplane(dp)
	t.Cleanup(d.frr.Stop)

	const (
		ipmonFirstMsg    = "ip-monitoring: FRR reload failed — NOT publishing the userspace snapshot (would split the FIB); staying dirty for retry"
		ipmonPeriodicMsg = "ip-monitoring: FRR reload still failing — NOT publishing the userspace snapshot (would split the FIB); staying dirty for retry"
		ipmonChangedMsg  = "ip-monitoring: FRR reload failed (failure class changed) — NOT publishing the userspace snapshot (would split the FIB); staying dirty for retry"
		ipmonSupDebugMsg = "ip-monitoring: FRR reload still failing (suppressed) — staying dirty for retry"
		ipmonRecovMsg    = "ip-monitoring: FRR reload recovered; resuming route overlay actuation"
	)

	// Attempt 1 (t=0s): 1 ipmon WARN + 1 frr WARN = 2 WARNs total.
	if ok := d.actuateRouteOverlayLocked(&config.Config{}); ok {
		t.Fatal("attempt 1: expected actuator failure on hard FRR error")
	}
	if len(dp.callsSnapshot()) != 0 {
		t.Fatalf("attempt 1: dataplane calls = %v, want none", dp.callsSnapshot())
	}
	if got := logs.countLevel(slog.LevelWarn); got != 2 {
		t.Fatalf("after 1st hard failure: total WARN count = %d, want 2 (1 frr + 1 ipmon)", got)
	}
	if got := len(logs.filter(slog.LevelWarn, ipmonFirstMsg)); got != 1 {
		t.Fatalf("after 1st hard failure: ipmon WARN count = %d, want 1", got)
	}
	if got := len(logs.filter(slog.LevelWarn, "FRR reload failed")); got != 1 {
		t.Fatalf("after 1st hard failure: frr WARN count = %d, want 1", got)
	}

	// Attempts 2..20 (t=3s..57s): 19 retries inside 60s -> ZERO new WARNs at
	// either layer!
	for i := 2; i <= 20; i++ {
		clockMu.Lock()
		curTime = curTime.Add(3 * time.Second)
		clockMu.Unlock()
		if ok := d.actuateRouteOverlayLocked(&config.Config{}); ok {
			t.Fatalf("attempt %d: expected actuator failure", i)
		}
	}
	if got := logs.countLevel(slog.LevelWarn); got != 2 {
		t.Fatalf("after 19 retries within 60s: total WARN count = %d, want 2 (no flood)", got)
	}
	if got := len(logs.filter(slog.LevelDebug, ipmonSupDebugMsg)); got != 19 {
		t.Fatalf("ipmon suppressed debug count = %d, want 19", got)
	}

	// Attempt 21 (t=60s): ipmon window elapsed -> emits periodic WARN with
	// failed_attempts=21, suppressed=19.
	clockMu.Lock()
	curTime = curTime.Add(3 * time.Second) // t=60s
	clockMu.Unlock()
	if ok := d.actuateRouteOverlayLocked(&config.Config{}); ok {
		t.Fatal("attempt 21: expected actuator failure")
	}
	periodic := logs.filter(slog.LevelWarn, ipmonPeriodicMsg)
	if len(periodic) != 1 {
		t.Fatalf("after 60s window: ipmon periodic WARN count = %d, want 1", len(periodic))
	}
	if periodic[0].attrs["failed_attempts"] != int64(21) || periodic[0].attrs["suppressed"] != int64(19) {
		t.Fatalf("ipmon periodic WARN attrs = %+v, want failed_attempts=21 suppressed=19", periodic[0].attrs)
	}

	// Attempt 22 (t=63s): suppressed inside new window.
	clockMu.Lock()
	curTime = curTime.Add(3 * time.Second)
	clockMu.Unlock()
	if ok := d.actuateRouteOverlayLocked(&config.Config{}); ok {
		t.Fatal("attempt 22: expected actuator failure")
	}
	if got := len(logs.filter(slog.LevelWarn, ipmonPeriodicMsg)); got != 1 {
		t.Fatalf("attempt 22 should be suppressed; periodic WARN count = %d", got)
	}

	// Attempt 23 (t=66s): distinct failure class -> emits WARN immediately at
	// BOTH layers.
	clockMu.Lock()
	curTime = curTime.Add(3 * time.Second)
	clockMu.Unlock()
	exec.mu.Lock()
	exec.vtyshOut = []byte("% Unknown command: bad-route\n")
	exec.mu.Unlock()
	if ok := d.actuateRouteOverlayLocked(&config.Config{}); ok {
		t.Fatal("attempt 23: expected actuator failure")
	}
	changed := logs.filter(slog.LevelWarn, ipmonChangedMsg)
	if len(changed) != 1 || changed[0].attrs["failed_attempts"] != int64(23) || changed[0].attrs["suppressed"] != int64(1) {
		t.Fatalf("ipmon changed WARN = %+v, want failed_attempts=23 suppressed=1", changed)
	}
	if got := len(logs.filter(slog.LevelWarn, "FRR reload failed (failure class changed)")); got != 1 {
		t.Fatalf("frr changed WARN count = %d, want 1", got)
	}

	// Attempt 24 (t=69s): FRR recovers -> publishes + bumps, logs 1 recovery
	// INFO at BOTH layers.
	clockMu.Lock()
	curTime = curTime.Add(3 * time.Second)
	clockMu.Unlock()
	exec.mu.Lock()
	exec.primaryFail = false
	exec.vtyshErr = nil
	exec.mu.Unlock()
	if ok := d.actuateRouteOverlayLocked(&config.Config{}); !ok {
		t.Fatal("attempt 24: expected actuator convergence on FRR recovery")
	}
	calls := dp.callsSnapshot()
	if len(calls) != 2 || calls[0] != "publish" || calls[1] != "bump" {
		t.Fatalf("recovery dataplane calls = %v, want [publish bump]", calls)
	}
	recov := logs.filter(slog.LevelInfo, ipmonRecovMsg)
	if len(recov) != 1 || recov[0].attrs["failed_attempts"] != int64(23) || recov[0].attrs["suppressed"] != int64(0) || recov[0].attrs["degraded"] != false {
		t.Fatalf("ipmon recovery INFO = %+v, want failed_attempts=23 suppressed=0 degraded=false", recov)
	}
	if got := len(logs.filter(slog.LevelInfo, "FRR reload recovered")); got != 1 {
		t.Fatalf("frr recovery INFO count = %d, want 1", got)
	}

	// Attempt 25 (t=72s): fresh hard failure immediately after recovery -> logs
	// first-failure WARN immediately again at BOTH layers.
	clockMu.Lock()
	curTime = curTime.Add(3 * time.Second)
	clockMu.Unlock()
	exec.mu.Lock()
	exec.primaryFail = true
	exec.vtyshErr = errors.New("exit status 1")
	exec.mu.Unlock()
	if ok := d.actuateRouteOverlayLocked(&config.Config{}); ok {
		t.Fatal("attempt 25: expected actuator failure on fresh FRR error")
	}
	if got := len(logs.filter(slog.LevelWarn, ipmonFirstMsg)); got != 2 {
		t.Fatalf("fresh failure after recovery: ipmon first-failure WARN count = %d, want 2", got)
	}
	if got := len(logs.filter(slog.LevelWarn, "FRR reload failed")); got != 2 {
		t.Fatalf("fresh failure after recovery: frr first-failure WARN count = %d, want 2", got)
	}
}

func TestIPMonHardFRRReloadFailureRecoversOnDegradedFallback19137(t *testing.T) {
	logs := installDaemonLogCapture19137(t)

	exec := &switchableFRRExec19137{
		primaryFail: true,
		vtyshErr:    errors.New("exit status 1"),
		vtyshOut:    []byte("vtysh down\n"),
	}
	fixed := time.Date(2026, 12, 3, 15, 0, 0, 0, time.UTC)

	dp := &fakeOverlayDP{}
	d := &Daemon{
		applySem:   semaphore.NewWeighted(1),
		frr:        frr.NewForTest(filepath.Join(t.TempDir(), "frr.conf"), exec),
		ipmon:      failedIPMonEngine(t),
		ipmonNowFn: func() time.Time { return fixed },
	}
	d.setDataplane(dp)
	t.Cleanup(d.frr.Stop)

	const (
		ipmonFirstMsg = "ip-monitoring: FRR reload failed — NOT publishing the userspace snapshot (would split the FIB); staying dirty for retry"
		ipmonRecovMsg = "ip-monitoring: FRR reload recovered; resuming route overlay actuation"
	)

	for i := 0; i < 3; i++ {
		if ok := d.actuateRouteOverlayLocked(&config.Config{}); ok {
			t.Fatalf("attempt %d: expected hard failure", i+1)
		}
	}
	if got := len(logs.filter(slog.LevelWarn, ipmonFirstMsg)); got != 1 {
		t.Fatalf("after 3 hard failures: ipmon WARN count = %d, want 1", got)
	}

	// Switch to degraded fallback (primary fails, vtysh -f succeeds): actuator
	// publishes and resets the hard-failure log episode.
	exec.mu.Lock()
	exec.vtyshErr = nil
	exec.mu.Unlock()
	if ok := d.actuateRouteOverlayLocked(&config.Config{}); !ok {
		t.Fatal("degraded fallback: expected actuator to publish and succeed")
	}
	recov := logs.filter(slog.LevelInfo, ipmonRecovMsg)
	if len(recov) != 1 || recov[0].attrs["failed_attempts"] != int64(3) || recov[0].attrs["suppressed"] != int64(2) || recov[0].attrs["degraded"] != true {
		t.Fatalf("degraded recovery INFO = %+v, want failed_attempts=3 suppressed=2 degraded=true", recov)
	}

	// Next hard failure logs WARN immediately again.
	exec.mu.Lock()
	exec.vtyshErr = errors.New("exit status 1")
	exec.mu.Unlock()
	if ok := d.actuateRouteOverlayLocked(&config.Config{}); ok {
		t.Fatal("fresh hard failure after degraded fallback: expected false")
	}
	if got := len(logs.filter(slog.LevelWarn, ipmonFirstMsg)); got != 2 {
		t.Fatalf("fresh hard failure after degraded recovery: ipmon WARN count = %d, want 2", got)
	}
}

func TestIPMonActuateRouteOverlayLogRaceFree19137(t *testing.T) {
	logs := installDaemonLogCapture19137(t)

	exec := &switchableFRRExec19137{
		primaryFail: true,
		vtyshErr:    errors.New("exit status 1"),
		vtyshOut:    []byte("vtysh busy\n"),
	}
	dp := &fakeOverlayDP{}
	d := &Daemon{
		applySem: semaphore.NewWeighted(1),
		frr:      frr.NewForTest(filepath.Join(t.TempDir(), "frr.conf"), exec),
		ipmon:    failedIPMonEngine(t),
	}
	d.setDataplane(dp)
	t.Cleanup(d.frr.Stop)

	var wg sync.WaitGroup
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 6; i++ {
				if err := d.applySem.Acquire(context.Background(), 1); err != nil {
					return
				}
				_ = d.actuateRouteOverlayLocked(&config.Config{})
				d.applySem.Release(1)
			}
		}()
	}
	wg.Wait()

	if got := logs.countLevel(slog.LevelWarn); got != 2 {
		t.Fatalf("24 concurrent retries inside 60s: total WARN count = %d, want 2 (1 frr + 1 ipmon)", got)
	}
}
