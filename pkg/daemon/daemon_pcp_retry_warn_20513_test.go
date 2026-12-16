package daemon

import (
	"bytes"
	"context"
	"log/slog"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/pcp"
)

// TestPCPListenerRetryDeduplicatesUnresolvedWarnAndStopsForUnknownVRF20513 pins
// that:
//  1. A statically unknown listen-vrf logs WARN once and does not spin a retry
//     worker forever against an unchanged config.
//  2. An absent listen-interface device logs WARN once across multiple retry
//     attempts, avoids repeated WARNs, and still rebinds automatically (with an
//     Info recovery log) when the device later appears.
func TestPCPListenerRetryDeduplicatesUnresolvedWarnAndStopsForUnknownVRF20513(t *testing.T) {
	var bufMu sync.Mutex
	var buf bytes.Buffer
	origLogger := slog.Default()
	handler := slog.NewTextHandler(&lockedWriter20513{mu: &bufMu, buf: &buf}, &slog.HandlerOptions{Level: slog.LevelInfo})
	slog.SetDefault(slog.New(handler))
	t.Cleanup(func() { slog.SetDefault(origLogger) })

	dp := newDrainingTestPCPClient19869()
	d := &Daemon{}
	d.pcpBackend = newDaemonPCPBackend(func() pcpDataplaneClient { return dp })
	defer d.stopPCP()

	var devPresent atomic.Bool
	d.pcpBackend.listener = &pcpListenerState{
		retryInterval: 10 * time.Millisecond,
		listenFn: func(b pcp.ListenBinding) (*net.UDPConn, error) {
			return net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		},
	}
	d.pcpIfIndexFn = func(dev string) (uint16, bool) {
		if dev == "dev-later" && devPresent.Load() {
			return 25, true
		}
		return 0, false
	}

	// 1. Unknown listen-vrf alone: warns once, does NOT start infinite retry worker.
	unknownVRFCfg := &config.Config{
		Security: config.SecurityConfig{
			NAT: config.NATConfig{
				PCP: &config.PCPConfig{
					Enabled:    true,
					ListenVRFs: []string{"nonexistent-vrf"},
				},
			},
		},
	}
	d.reconcilePCP(unknownVRFCfg)
	if d.pcpBackend.listenerRetryRunning() {
		t.Fatal("unknown listen-vrf must not spin a perpetual retry loop against unchanged config")
	}
	bufMu.Lock()
	unknownWarns := strings.Count(buf.String(), "pcp: skipping unknown listen-vrf routing-instance")
	buf.Reset()
	bufMu.Unlock()
	if unknownWarns != 1 {
		t.Fatalf("unknown listen-vrf WARN count = %d, want 1", unknownWarns)
	}

	// 2. Absent listen-interface device: warns ONCE across repeated retry ticks,
	//    then automatically rebinds and logs recovery when the device appears.
	absentDevCfg := &config.Config{
		Security: config.SecurityConfig{
			NAT: config.NATConfig{
				PCP: &config.PCPConfig{
					Enabled:          true,
					ListenInterfaces: []string{"dev-later"},
				},
			},
		},
	}
	d.reconcilePCP(absentDevCfg)
	if !d.pcpBackend.listenerRetryRunning() {
		t.Fatal("absent listen-interface device must start background rebind retry")
	}
	// Drive several deterministic retry passes while device is still absent.
	for i := 0; i < 5; i++ {
		if done := d.reconcilePCPListenerRetry(context.Background()); done {
			t.Fatal("retry unexpectedly reported converged while device was absent")
		}
	}
	bufMu.Lock()
	absentWarns := strings.Count(buf.String(), "pcp: skipping unresolved listen-interface")
	bufMu.Unlock()
	if absentWarns != 1 {
		t.Fatalf("unresolved listen-interface WARN count across 5 retries = %d, want 1", absentWarns)
	}

	// Now make the device appear without another config apply -> auto-rebind + recovery log.
	devPresent.Store(true)
	deadline := time.Now().Add(2 * time.Second)
	for {
		d.pcpMu.Lock()
		ln := d.pcpLn
		d.pcpMu.Unlock()
		if ln != nil && len(ln.ActiveBindings()) == 1 && !d.pcpBackend.listenerRetryRunning() {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("listen-interface device did not auto-rebind after appearing")
		}
		time.Sleep(10 * time.Millisecond)
	}
	bufMu.Lock()
	gotLog := buf.String()
	bufMu.Unlock()
	if !strings.Contains(gotLog, "pcp: previously unresolved listen binding resolved") {
		t.Fatalf("expected recovery Info log after device resolved, got:\n%s", gotLog)
	}
}

type lockedWriter20513 struct {
	mu  *sync.Mutex
	buf *bytes.Buffer
}

func (w *lockedWriter20513) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.Write(p)
}
