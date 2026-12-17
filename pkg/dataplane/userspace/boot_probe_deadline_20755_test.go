package userspace

import (
	"bufio"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// TestProbeStatusSharesSingleAbsoluteDeadlineAcrossDialAndIO20755 pins #20755:
// ProbeStatus must anchor one absolute deadline shared across dial and socket
// I/O rather than restarting a fresh full-duration socket deadline after dial.
//   - 70% dial delay + 70% reply delay (both individually under budget, 140%
//     combined) MUST expire with a timeout error rather than succeeding.
//   - 20% dial delay + 20% reply delay (40% combined) MUST succeed.
func TestProbeStatusSharesSingleAbsoluteDeadlineAcrossDialAndIO20755(t *testing.T) {
	startDelayedStatusServer := func(t *testing.T, replyDelay time.Duration) string {
		t.Helper()
		dir, err := os.MkdirTemp("", "p20755-*")
		if err != nil {
			t.Fatalf("MkdirTemp: %v", err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(dir) })
		sock := filepath.Join(dir, "c.sock")
		ln, err := net.Listen("unix", sock)
		if err != nil {
			t.Fatalf("listen unix %s: %v", sock, err)
		}
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			defer conn.Close()
			_, _ = bufio.NewReader(conn).ReadBytes('\n')
			if replyDelay > 0 {
				time.Sleep(replyDelay)
			}
			resp := ControlResponse{
				OK: true,
				Status: &ProcessStatus{
					PID:             4242,
					Enabled:         true,
					ForwardingArmed: true,
				},
			}
			body, _ := json.Marshal(resp)
			body = append(body, '\n')
			_, _ = conn.Write(body)
		}()
		t.Cleanup(func() {
			_ = ln.Close()
			wg.Wait()
		})
		return sock
	}

	const budget = 200 * time.Millisecond

	t.Run("70pct dial plus 70pct reply expires", func(t *testing.T) {
		sock := startDelayedStatusServer(t, 140*time.Millisecond)
		prev := beforeRoundTripDialHook
		beforeRoundTripDialHook = func(_, _ string, _ time.Duration) {
			time.Sleep(140 * time.Millisecond)
		}
		t.Cleanup(func() { beforeRoundTripDialHook = prev })

		st, err := ProbeStatus(sock, budget)
		if err == nil {
			t.Fatalf("ProbeStatus succeeded after 70%%+70%% budget overrun (status=%+v); want deadline timeout", st)
		}
	})

	t.Run("20pct dial plus 20pct reply succeeds", func(t *testing.T) {
		sock := startDelayedStatusServer(t, 40*time.Millisecond)
		prev := beforeRoundTripDialHook
		beforeRoundTripDialHook = func(_, _ string, _ time.Duration) {
			time.Sleep(40 * time.Millisecond)
		}
		t.Cleanup(func() { beforeRoundTripDialHook = prev })

		st, err := ProbeStatus(sock, budget)
		if err != nil {
			t.Fatalf("ProbeStatus failed within 20%%+20%% budget: %v", err)
		}
		if st == nil || !st.Enabled || !st.ForwardingArmed || st.PID != 4242 {
			t.Fatalf("ProbeStatus status = %+v, want PID=4242 Enabled=true ForwardingArmed=true", st)
		}
	})
}
