package daemon

import (
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/pcp"
)

// TestPCPStatsAtomicListenerSnapshotAcrossMidReadRecovery20818 pauses PCPStats
// inside srv.Expire (after d.pcpMu is released) while the last failed listener
// binding recovers completely. PCPStats must return either the complete old
// tuple or complete new tuple — never a torn active=2/desired=2/failed=1 mix —
// and a follow-up read must report the stable healthy state.
func TestPCPStatsAtomicListenerSnapshotAcrossMidReadRecovery20818(t *testing.T) {
	dp := newDrainingTestPCPClient19869()
	d := &Daemon{}
	d.pcpBackend = newDaemonPCPBackend(func() pcpDataplaneClient { return dp })
	defer d.stopPCP()

	var failB atomic.Bool
	failB.Store(true)
	d.pcpBackend.listener = &pcpListenerState{
		retryInterval: 10 * time.Millisecond,
		listenFn: func(b pcp.ListenBinding) (*net.UDPConn, error) {
			if b.Device == "dev-b" && failB.Load() {
				return nil, errors.New("simulated transient EADDRINUSE")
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

	d.reconcilePCP(cfg)

	// Stop the periodic expiry loop so only our PCPStats call triggers the
	// deterministic preCheck barrier inside srv.Expire(now).
	d.pcpMu.Lock()
	srv := d.pcpSrv
	d.pcpMu.Unlock()
	if srv == nil {
		t.Fatal("expected initialized PCP server")
	}
	srv.StopExpiry()

	enteredExpiry := make(chan struct{})
	releaseExpiry := make(chan struct{})
	var barrierOnce sync.Once
	srv.SetPreCheckHook(func(time.Time) {
		barrierOnce.Do(func() {
			close(enteredExpiry)
			<-releaseExpiry
		})
	})

	statsCh := make(chan *pcp.Stats, 1)
	go func() {
		statsCh <- d.PCPStats()
	}()

	select {
	case <-enteredExpiry:
	case <-time.After(2 * time.Second):
		t.Fatal("PCPStats did not reach srv.Expire barrier")
	}

	// Recover dev-b completely while PCPStats is paused after unlocking pcpMu.
	failB.Store(false)
	deadline := time.Now().Add(2 * time.Second)
	for {
		d.pcpMu.Lock()
		ln := d.pcpLn
		failed := d.pcpFailedBindings
		desired := d.pcpDesiredBindings
		active := 0
		if ln != nil {
			active = len(ln.ActiveBindings())
		}
		retrying := d.pcpBackend.listenerRetryRunning()
		d.pcpMu.Unlock()
		if desired == 2 && active == 2 && failed == 0 && !retrying {
			break
		}
		if time.Now().After(deadline) {
			close(releaseExpiry)
			t.Fatalf("dev-b did not converge while PCPStats was paused: desired=%d active=%d failed=%d retrying=%v",
				desired, active, failed, retrying)
		}
		time.Sleep(10 * time.Millisecond)
	}

	close(releaseExpiry)

	var mid *pcp.Stats
	select {
	case mid = <-statsCh:
	case <-time.After(2 * time.Second):
		t.Fatal("PCPStats did not finish after releasing expiry barrier")
	}
	if mid == nil || !mid.ListenerStateKnown {
		t.Fatalf("expected valid mid-recovery PCPStats, got %+v", mid)
	}
	isCompleteOld := mid.BindingsDesired == 2 && mid.BindingsActive == 1 &&
		mid.BindingsFailed == 1 && mid.BindingsUnresolved == 0 &&
		mid.ListenerRetrying && mid.ListenerDegraded()
	isCompleteNew := mid.BindingsDesired == 2 && mid.BindingsActive == 2 &&
		mid.BindingsFailed == 0 && mid.BindingsUnresolved == 0 &&
		!mid.ListenerRetrying && !mid.ListenerDegraded()
	if !isCompleteOld && !isCompleteNew {
		t.Fatalf("PCPStats returned torn listener snapshot across recovery: %+v (degraded=%v)",
			mid, mid.ListenerDegraded())
	}

	// Follow-up read must report the stable recovered state.
	after := d.PCPStats()
	if after == nil || after.BindingsDesired != 2 || after.BindingsActive != 2 ||
		after.BindingsFailed != 0 || after.BindingsUnresolved != 0 ||
		after.ListenerRetrying || after.ListenerDegraded() {
		t.Fatalf("follow-up PCPStats not cleanly recovered: %+v", after)
	}
}
