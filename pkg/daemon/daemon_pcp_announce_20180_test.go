package daemon

import (
	"encoding/binary"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/pcp"
)

// TestDaemonPCPEmitsUnsolicitedAnnounceOnStartupAndHelperReset20180 pins that:
//  1. Cold startup emits RFC 6887 §14.1.3 unsolicited ANNOUNCE on every served
//     inside interface/VRF.
//  2. Steady non-reset config reconciles emit ZERO unsolicited ANNOUNCE packets.
//  3. A userspace helper generation change (state loss) resets leases/epoch and
//     emits unsolicited ANNOUNCE with the new epoch on every served binding.
func TestDaemonPCPEmitsUnsolicitedAnnounceOnStartupAndHelperReset20180(t *testing.T) {
	dp := &genFencedPCPDataplane{}
	dp.gen.Store(1)

	d := &Daemon{}
	d.pcpBackend = newDaemonPCPBackend(func() pcpDataplaneClient { return dp })
	defer d.stopPCP()

	type rec struct {
		dev   string
		dst   string
		epoch uint32
	}
	var mu sync.Mutex
	var sent []rec

	d.pcpBackend.listener = &pcpListenerState{
		listenFn: func(b pcp.ListenBinding) (*net.UDPConn, error) {
			return net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		},
		announceSendFn: func(b pcp.ListenBinding, _ *net.UDPConn, dst *net.UDPAddr, pkt []byte) error {
			// #20180: b.genMu must NOT be held across UDP ANNOUNCE I/O or
			// srv.Epoch(now) pre-check (would self-deadlock on re-entry).
			if !d.pcpBackend.genMu.TryLock() {
				t.Errorf("b.genMu was still held during AnnounceStateLoss UDP send on %s", b.Device)
			} else {
				d.pcpBackend.genMu.Unlock()
			}
			mu.Lock()
			sent = append(sent, rec{
				dev:   b.Device,
				dst:   dst.String(),
				epoch: binary.BigEndian.Uint32(pkt[8:12]),
			})
			mu.Unlock()
			return nil
		},
	}
	d.pcpIfIndexFn = func(dev string) (uint16, bool) {
		switch dev {
		case "ge-0-0-1":
			return 10, true
		case "ge-0-0-2":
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
					ListenInterfaces: []string{"ge-0-0-1", "ge-0-0-2"},
				},
			},
		},
	}

	// 1. Cold startup emits unsolicited ANNOUNCE across both served interfaces
	//    (IPv4 + IPv6 multicast on each = 4 datagrams).
	d.reconcilePCP(cfg)
	mu.Lock()
	startupCount := len(sent)
	mu.Unlock()
	if startupCount != 4 {
		t.Fatalf("cold startup unsolicited ANNOUNCE count = %d, want 4", startupCount)
	}

	// 2. Healthy re-reconcile emits zero additional announcements.
	d.reconcilePCP(cfg)
	mu.Lock()
	afterSteady := len(sent)
	mu.Unlock()
	if afterSteady != startupCount {
		t.Fatalf("healthy steady reconcile emitted %d extra ANNOUNCE datagrams", afterSteady-startupCount)
	}

	// 3. Helper generation change (after >= 1s cooldown via listener min-interval)
	//    resets leases/epoch and emits unsolicited ANNOUNCE on both served interfaces.
	d.pcpMu.Lock()
	ln := d.pcpLn
	d.pcpMu.Unlock()
	ln.SetAnnounceMinInterval(time.Nanosecond)

	dp.simulateHelperRestart(2)
	mu.Lock()
	afterReset := len(sent)
	mu.Unlock()
	if afterReset != startupCount+4 {
		t.Fatalf("helper generation reset emitted %d ANNOUNCE datagrams, want 4 (total=%d)",
			afterReset-startupCount, afterReset)
	}
}
