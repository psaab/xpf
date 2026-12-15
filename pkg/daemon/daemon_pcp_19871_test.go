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

// #19871: Adding binding B whose socket bind transiently fails must preserve
// healthy serving socket A, automatically recover B without a second config
// apply once the bind error clears, and still close removed A while B fails.
func TestDaemonPCPListenerReconcilePreservesHealthyAndRetriesFailed19871(t *testing.T) {
	dp := newDrainingTestPCPClient19869()
	d := &Daemon{}
	d.pcpBackend = newDaemonPCPBackend(func() pcpDataplaneClient { return dp })
	defer d.stopPCP()

	var failB atomic.Bool
	var bindMu sync.Mutex
	boundConns := make(map[string]*net.UDPConn)
	bindCalls := make(map[string]int)

	d.pcpBackend.listener = &pcpListenerState{
		retryInterval: 15 * time.Millisecond,
		listenFn: func(b pcp.ListenBinding) (*net.UDPConn, error) {
			bindMu.Lock()
			bindCalls[b.Device]++
			bindMu.Unlock()
			if b.Device == "dev-b" && failB.Load() {
				return nil, errors.New("transient bind failure on dev-b")
			}
			// Bind an ephemeral loopback UDP socket so no root/SO_BINDTODEVICE is required.
			c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
			if err != nil {
				return nil, err
			}
			bindMu.Lock()
			boundConns[b.Device] = c
			bindMu.Unlock()
			return c, nil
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

	makeCfg := func(ifaces ...string) *config.Config {
		return &config.Config{
			Security: config.SecurityConfig{
				NAT: config.NATConfig{
					PCP: &config.PCPConfig{
						Enabled:          true,
						ListenInterfaces: ifaces,
					},
				},
			},
		}
	}

	snapshotListener := func() (*pcp.Listener, []pcp.ListenBinding) {
		d.pcpMu.Lock()
		ln := d.pcpLn
		d.pcpMu.Unlock()
		if ln == nil {
			return nil, nil
		}
		return ln, ln.ActiveBindings()
	}

	// 1. Start serving healthy binding A.
	d.reconcilePCP(makeCfg("dev-a"))
	if ln, active := snapshotListener(); ln == nil || len(active) != 1 || active[0].Device != "dev-a" {
		t.Fatalf("expected active binding [dev-a], got ln=%v active=%+v", ln, active)
	}
	bindMu.Lock()
	connA := boundConns["dev-a"]
	bindMu.Unlock()

	// 2. Add binding B while B fails transiently -> A MUST stay bound on the
	//    exact same socket (no tear-down/rebind) and retry loop must start.
	failB.Store(true)
	d.reconcilePCP(makeCfg("dev-a", "dev-b"))
	_, active := snapshotListener()
	if len(active) != 1 || active[0].Device != "dev-a" {
		t.Fatalf("while B failed, expected A retained; got %+v", active)
	}
	bindMu.Lock()
	if boundConns["dev-a"] != connA || bindCalls["dev-a"] != 1 {
		bindMu.Unlock()
		t.Fatalf("healthy socket A was unnecessarily rebound: bindCalls=%d", bindCalls["dev-a"])
	}
	bindMu.Unlock()
	if !d.pcpBackend.listenerRetryRunning() {
		t.Fatalf("expected listener rebind retry loop running after B bind failure")
	}

	// 3. Clear B's transient failure WITHOUT a second config apply -> B MUST
	//    recover automatically and both A and B must be active!
	failB.Store(false)
	deadline := time.Now().Add(2 * time.Second)
	for {
		_, active = snapshotListener()
		if len(active) == 2 && !d.pcpBackend.listenerRetryRunning() {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("B did not recover automatically: active=%+v retryRunning=%v",
				active, d.pcpBackend.listenerRetryRunning())
		}
		time.Sleep(10 * time.Millisecond)
	}

	// 4. Remove A while B is forced to fail on a port change -> A MUST still close
	//    and d.pcpLn MUST remain nil with zero active sockets!
	failB.Store(true)
	cfgOnlyBNewPort := &config.Config{
		Security: config.SecurityConfig{
			NAT: config.NATConfig{
				PCP: &config.PCPConfig{
					Enabled:          true,
					ListenPort:       5352,
					ListenInterfaces: []string{"dev-b"},
				},
			},
		},
	}
	d.reconcilePCP(cfgOnlyBNewPort)
	if ln, active := snapshotListener(); ln != nil || len(active) != 0 {
		t.Fatalf("expected d.pcpLn == nil when only remaining binding fails, got ln=%v active=%+v", ln, active)
	}
	// Verify connA is actually closed (WriteTo / LocalAddr or Read fails with net.ErrClosed).
	if _, err := connA.WriteToUDP([]byte{0}, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9}); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("expected removed socket A to be closed, got err=%v", err)
	}
}
