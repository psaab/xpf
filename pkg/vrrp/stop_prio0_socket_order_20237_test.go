package vrrp

import (
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
)

type closeTrackingPacketConn20237 struct {
	net.PacketConn
	closed atomic.Bool
}

func (c *closeTrackingPacketConn20237) Close() error {
	c.closed.Store(true)
	if c.PacketConn != nil {
		return c.PacketConn.Close()
	}
	return nil
}

// TestStopSendsPriorityZeroBeforeClosingSockets20237 verifies that calling
// vi.stop() on a live MASTER instance transmits all 3 RFC 5798 priority-0
// resignation advertisements while send sockets are still open, and closes the
// socket descriptors only after the run loop exits (#20237).
func TestStopSendsPriorityZeroBeforeClosingSockets20237(t *testing.T) {
	realConn4, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp4: %v", err)
	}
	t.Cleanup(func() { _ = realConn4.Close() })
	conn4 := &closeTrackingPacketConn20237{PacketConn: realConn4}

	vi := newInstance(Instance{
		Interface:         "eth0",
		GroupID:           10,
		Priority:          200,
		AdvertiseInterval: 1000,
		VirtualAddresses:  []string{"10.0.0.1/24"},
	}, &net.Interface{Name: "eth0", Index: 1, MTU: 1500}, make(chan VRRPEvent, 16), nil)
	vi.conn = conn4
	vi.afPacketFD = -1
	vi.setLocalIP(net.IPv4(10, 0, 0, 2))
	vi.suppressGARP.Store(true)
	installFakeVIPNetlink(vi)
	// Make VIP removal take a brief bounded moment so pre-fix stop() (which
	// closed sockets before <-vi.stopped) deterministically closes conn4
	// before resignForShutdown reaches sendAdvert(0).
	vi.addrDelFn = func(_ netlink.Link, _ *netlink.Addr) error {
		time.Sleep(15 * time.Millisecond)
		return nil
	}

	var prio0SentOpen atomic.Int32
	var prio0SentClosed atomic.Int32
	prevSend := sendPacketFn
	sendPacketFn = func(sender *vrrpInstance, pkt *VRRPPacket, isIPv6 bool) error {
		if sender != vi {
			return nil
		}
		if conn4.closed.Load() {
			if pkt.Priority == 0 {
				prio0SentClosed.Add(1)
			}
			return errors.New("use of closed network connection")
		}
		if pkt.Priority == 0 {
			prio0SentOpen.Add(1)
		}
		return nil
	}
	t.Cleanup(func() { sendPacketFn = prevSend })

	masterReady := make(chan struct{})
	vi.setState(StateMaster)
	go func() {
		defer close(vi.stopped)
		masterDownTimer := time.NewTimer(time.Hour)
		defer masterDownTimer.Stop()
		advertTimer := time.NewTimer(time.Hour)
		defer advertTimer.Stop()
		close(masterReady)
		for {
			if vi.stepMaster(masterDownTimer, advertTimer) {
				return
			}
		}
	}()
	<-masterReady

	vi.stop()

	if !conn4.closed.Load() {
		t.Fatal("stop() did not close socket descriptors after run loop exit")
	}
	if closedWrites := prio0SentClosed.Load(); closedWrites != 0 {
		t.Fatalf("stop() closed sockets before priority-0 burst: %d writes hit closed conn (#20237)", closedWrites)
	}
	if openWrites := prio0SentOpen.Load(); openWrites != 3 {
		t.Fatalf("priority-0 adverts sent on open socket = %d, want 3 (#20237)", openWrites)
	}
}
