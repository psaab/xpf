package daemon

import (
	"bytes"
	"errors"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/pcp"
)

// TestPCPStatsExposeListenerStateZeroDegradedAndRecovered20193 pins that
// Daemon.PCPStats publishes accurate listener binding counts and retry state:
// zero active bindings is reported as not-listening/degraded, partial bind
// failure is reported as degraded, and automatic retry recovery clears degraded.
func TestPCPStatsExposeListenerStateZeroDegradedAndRecovered20193(t *testing.T) {
	dp := newDrainingTestPCPClient19869()
	d := &Daemon{}
	d.pcpBackend = newDaemonPCPBackend(func() pcpDataplaneClient { return dp })
	defer d.stopPCP()

	var failA, failB atomic.Bool
	d.pcpBackend.listener = &pcpListenerState{
		retryInterval: 15 * time.Millisecond,
		listenFn: func(b pcp.ListenBinding) (*net.UDPConn, error) {
			if (b.Device == "dev-a" && failA.Load()) || (b.Device == "dev-b" && failB.Load()) {
				return nil, errors.New("simulated EADDRINUSE")
			}
			return net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		},
	}
	d.pcpIfIndexFn = func(dev string) (uint16, bool) {
		switch dev {
		case "dev-a":
			return 10, true
		case "dev-b":
			return 11, true
		default:
			return 0, false
		}
	}

	cfg := &config.Config{
		Security: config.SecurityConfig{
			NAT: config.NATConfig{
				PCP: &config.PCPConfig{
					Enabled:          true,
					ListenPort:       5351,
					ListenInterfaces: []string{"dev-a", "dev-b"},
				},
			},
		},
	}

	// 1. Both sockets fail -> zero active bindings, degraded, retrying.
	failA.Store(true)
	failB.Store(true)
	d.reconcilePCP(cfg)
	st := d.PCPStats()
	if st == nil || !st.ListenerStateKnown {
		t.Fatalf("expected non-nil PCPStats with ListenerStateKnown, got %+v", st)
	}
	if st.BindingsActive != 0 || st.BindingsDesired != 2 || st.BindingsFailed != 2 || !st.ListenerDegraded() || !st.ListenerRetrying {
		t.Fatalf("zero-active stats mismatch: %+v", st)
	}
	var out bytes.Buffer
	pcp.FormatStats(&out, st)
	if !strings.Contains(out.String(), "not listening (0 active sockets") {
		t.Fatalf("FormatStats for 0 active sockets must report not listening, got:\n%s", out.String())
	}

	// 2. Allow dev-a only -> partial binding (1/2) must remain degraded.
	failA.Store(false)
	deadline := time.Now().Add(2 * time.Second)
	for {
		st = d.PCPStats()
		if st != nil && st.BindingsActive == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("dev-a did not bind during retry; stats=%+v", st)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !st.ListenerDegraded() || st.BindingsFailed != 1 {
		t.Fatalf("partial binding stats must be degraded (1/2), got %+v", st)
	}

	// 3. Allow dev-b -> full convergence clears degraded and stops retry.
	failB.Store(false)
	deadline = time.Now().Add(2 * time.Second)
	for {
		st = d.PCPStats()
		if st != nil && st.BindingsActive == 2 && !st.ListenerDegraded() && !st.ListenerRetrying {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("dev-b did not recover to healthy state; stats=%+v", st)
		}
		time.Sleep(10 * time.Millisecond)
	}
}
