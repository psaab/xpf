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

func TestPCPListenerRetryDoesNotLoseNewerRequestDuringRetirement20665(t *testing.T) {
	t.Run("newer failing binding added during announce pause recovers autonomously", func(t *testing.T) {
		dp := newDrainingTestPCPClient19869()
		d, _ := testPCPDaemonFor19869(t, dp)
		defer d.stopPCP()

		var allowMu sync.Mutex
		allowBind := map[string]bool{
			"dev-a": false,
			"dev-b": false,
		}
		announceEntered := make(chan struct{})
		releaseAnnounce := make(chan struct{})
		var announceOnce sync.Once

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
		d.pcpBackend.listener = &pcpListenerState{
			retryInterval: 10 * time.Millisecond,
			listenFn: func(b pcp.ListenBinding) (*net.UDPConn, error) {
				allowMu.Lock()
				ok := allowBind[b.Device]
				allowMu.Unlock()
				if !ok {
					return nil, errors.New("simulated bind failure on " + b.Device)
				}
				return net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
			},
			announceSendFn: func(pcp.ListenBinding, *net.UDPConn, *net.UDPAddr, []byte) error {
				announceOnce.Do(func() {
					close(announceEntered)
					<-releaseAnnounce
				})
				return nil
			},
		}

		cfg1 := &config.Config{
			Security: config.SecurityConfig{
				NAT: config.NATConfig{
					PCP: &config.PCPConfig{
						Enabled:          true,
						ListenInterfaces: []string{"dev-a"},
					},
				},
			},
		}
		cfg2 := &config.Config{
			Security: config.SecurityConfig{
				NAT: config.NATConfig{
					PCP: &config.PCPConfig{
						Enabled:          true,
						ListenInterfaces: []string{"dev-a", "dev-b"},
					},
				},
			},
		}

		// 1. Initial reconcile fails binding dev-a and starts retry worker.
		d.reconcilePCP(cfg1)
		if !d.pcpBackend.listenerRetryRunning() {
			t.Fatal("expected listener retry worker to start for failing dev-a")
		}

		// 2. Allow dev-a to bind; worker succeeds inside pcpMu, unlocks, and pauses
		//    in the deferred startup announce hook.
		allowMu.Lock()
		allowBind["dev-a"] = true
		allowMu.Unlock()

		select {
		case <-announceEntered:
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for retry worker to enter startup announce hook")
		}

		// 3. While old worker is paused post-unlock (before retiring), commit cfg2
		//    which adds failing dev-b and calls ensureListenerRetry(cfg2, ...).
		d.reconcilePCP(cfg2)

		// 4. Release the old worker from announce, then allow dev-b to bind.
		close(releaseAnnounce)
		time.Sleep(30 * time.Millisecond)
		allowMu.Lock()
		allowBind["dev-b"] = true
		allowMu.Unlock()

		// 5. Worker MUST stay alive for rev 2, bind dev-b autonomously, and retire cleanly.
		waitCond20010(t, 3*time.Second, "autonomous recovery of dev-b and clean retirement", func() bool {
			d.pcpMu.Lock()
			failed := d.pcpFailedBindings
			ln := d.pcpLn
			d.pcpMu.Unlock()
			return ln != nil && len(ln.ActiveBindings()) == 2 && failed == 0 && !d.pcpBackend.listenerRetryRunning()
		})
	})

	t.Run("unchanged desired work still retires cleanly", func(t *testing.T) {
		dp := newDrainingTestPCPClient19869()
		d, _ := testPCPDaemonFor19869(t, dp)
		defer d.stopPCP()

		var allow atomic.Bool
		d.pcpIfIndexFn = func(dev string) (uint16, bool) {
			if dev == "dev-a" {
				return 10, true
			}
			return 0, false
		}
		d.pcpBackend.listener = &pcpListenerState{
			retryInterval: 10 * time.Millisecond,
			listenFn: func(pcp.ListenBinding) (*net.UDPConn, error) {
				if !allow.Load() {
					return nil, errors.New("not ready")
				}
				return net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
			},
			announceSendFn: func(pcp.ListenBinding, *net.UDPConn, *net.UDPAddr, []byte) error {
				return nil
			},
		}
		cfg := &config.Config{
			Security: config.SecurityConfig{
				NAT: config.NATConfig{
					PCP: &config.PCPConfig{
						Enabled:          true,
						ListenInterfaces: []string{"dev-a"},
					},
				},
			},
		}

		d.reconcilePCP(cfg)
		if !d.pcpBackend.listenerRetryRunning() {
			t.Fatal("expected listener retry running")
		}
		allow.Store(true)
		waitCond20010(t, 3*time.Second, "clean retry retirement", func() bool {
			return !d.pcpBackend.listenerRetryRunning()
		})
	})
}
