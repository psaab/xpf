package dhcprelay

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv4"
	"github.com/insomniacslk/dhcp/dhcpv6"
)

type selectiveFailPacketConn struct {
	*fakeConn
	failAddrs map[string]error
}

func (c *selectiveFailPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if addr != nil {
		if err, ok := c.failAddrs[addr.String()]; ok && err != nil {
			return 0, err
		}
	}
	return c.fakeConn.WriteTo(p, addr)
}

// #20694: both IPv4 and IPv6 relays must increment RequestsRelayed once per
// input request iff at least one upstream send succeeds, and expose individual
// per-destination send errors via RequestsSendFailed in Manager.Stats().
func TestDHCPRelayAccountingMatchesAcrossFamilies_20694(t *testing.T) {
	cases := []struct {
		name           string
		failFirst      bool
		failSecond     bool
		wantRelayed    uint64
		wantSendFailed uint64
	}{
		{name: "0_of_2_succeed", failFirst: true, failSecond: true, wantRelayed: 0, wantSendFailed: 2},
		{name: "1_of_2_succeed", failFirst: true, failSecond: false, wantRelayed: 1, wantSendFailed: 1},
		{name: "2_of_2_succeed", failFirst: false, failSecond: false, wantRelayed: 1, wantSendFailed: 0},
	}

	for _, tc := range cases {
		t.Run("ipv4/"+tc.name, func(t *testing.T) {
			srv1 := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 1), Port: 67}
			srv2 := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 2), Port: 67}
			failMap := map[string]error{}
			if tc.failFirst {
				failMap[srv1.String()] = errors.New("injected: ENETUNREACH")
			}
			if tc.failSecond {
				failMap[srv2.String()] = errors.New("injected: ENETUNREACH")
			}

			srvConn := &selectiveFailPacketConn{fakeConn: newFakeConn(), failAddrs: failMap}
			ir := &interfaceRelay{
				ifaceName:     "ge-0/0/1.0",
				kernelName:    "ge-0-0-1",
				maxHopCount:   defaultMaxHopCount,
				maxPacketRate: 100,
				pending:       newPendingTable(64, time.Minute, time.Now),
			}
			m := &Manager{relays: map[string]*interfaceRelay{"ge-0/0/1.0": ir}, now: time.Now}
			proc := newClientRequestProcessor(context.Background(), m, ir, net.IPv4(10, 0, 1, 1), []*net.UDPAddr{srv1, srv2}, srvConn)

			pkt, err := dhcpv4.NewDiscovery(net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x01})
			if err != nil {
				t.Fatalf("NewDiscovery: %v", err)
			}
			proc.process(pkt.ToBytes(), &net.UDPAddr{IP: net.IPv4(0, 0, 0, 0), Port: 68})

			stats := m.Stats()
			if len(stats) != 1 {
				t.Fatalf("Stats len = %d, want 1", len(stats))
			}
			if stats[0].RequestsRelayed != tc.wantRelayed || stats[0].RequestsSendFailed != tc.wantSendFailed {
				t.Fatalf("v4 Stats = (relayed=%d, sendFailed=%d), want (%d, %d)",
					stats[0].RequestsRelayed, stats[0].RequestsSendFailed, tc.wantRelayed, tc.wantSendFailed)
			}
		})

		t.Run("ipv6/"+tc.name, func(t *testing.T) {
			srv1 := &net.UDPAddr{IP: net.ParseIP("2001:db8:2069::1"), Port: 547}
			srv2 := &net.UDPAddr{IP: net.ParseIP("2001:db8:2069::2"), Port: 547}
			failMap := map[string]error{}
			if tc.failFirst {
				failMap[srv1.String()] = errors.New("injected: ENETUNREACH")
			}
			if tc.failSecond {
				failMap[srv2.String()] = errors.New("injected: ENETUNREACH")
			}

			clientConn := newFakeConn()
			clientConn.srcAddr = &net.UDPAddr{IP: net.ParseIP("fe80::10"), Port: 546}
			srvConn := &selectiveFailPacketConn{fakeConn: newFakeConn(), failAddrs: failMap}

			relay := &dhcpV6Relay{
				ifaceName:     "ge-0/0/1.0",
				kernelName:    "ge-0-0-1",
				maxPacketRate: 100,
				pending:       newPendingTableOf[pending6Key, pending6Entry](64, time.Minute, time.Now),
			}
			v6m := &dhcpV6Manager{
				relays: map[string]*dhcpV6Relay{"ge-0/0/1.0": relay},
				now:    time.Now,
			}
			m := &Manager{v6: v6m}

			msg := newDHCPV6BindingMessage(t, dhcpv6.TransactionID{0x11, 0x22, 0x33})
			clientConn.push(msg.ToBytes())
			_ = clientConn.Close() // exit loop after reading the queued packet

			v6m.runDHCPV6ClientLoop(
				context.Background(),
				relay,
				clientConn,
				srvConn,
				net.ParseIP("2001:db8:1::1"),
				[]*net.UDPAddr{srv1, srv2},
				nil,
			)

			stats := m.Stats()
			if len(stats) != 1 {
				t.Fatalf("Stats len = %d, want 1", len(stats))
			}
			if stats[0].RequestsRelayed != tc.wantRelayed || stats[0].RequestsSendFailed != tc.wantSendFailed {
				t.Fatalf("v6 Stats = (relayed=%d, sendFailed=%d), want (%d, %d)",
					stats[0].RequestsRelayed, stats[0].RequestsSendFailed, tc.wantRelayed, tc.wantSendFailed)
			}
		})
	}
}

// #20779: DHCPv6 shared reply dispatcher restart must back off with a prompt
// initial retry and capped exponential delay instead of retrying every 10ms
// forever, cancel immediately on last target release, and deliver a working
// replacement socket on recovery.
func TestDHCPv6ReplyDispatcherRestartUsesCappedBackoffAndCancels_20779(t *testing.T) {
	origWait := dhcpV6RestartWaitFn
	t.Cleanup(func() { dhcpV6RestartWaitFn = origWait })

	t.Run("persistent failure backs off over simulated minute and cancels on release", func(t *testing.T) {
		var mu sync.Mutex
		var delays []time.Duration
		var simElapsed time.Duration
		minuteReached := make(chan struct{})
		releaseGate := make(chan struct{})

		dhcpV6RestartWaitFn = func(ctx context.Context, d time.Duration) bool {
			mu.Lock()
			delays = append(delays, d)
			simElapsed += d
			doneMinute := simElapsed >= time.Minute
			mu.Unlock()
			if doneMinute {
				select {
				case <-minuteReached:
				default:
					close(minuteReached)
				}
				select {
				case <-ctx.Done():
					return false
				case <-releaseGate:
					return true
				}
			}
			return ctx.Err() == nil
		}

		dead := newFakeConn()
		dead.readErr = errors.New("dead upstream socket")
		var attempts atomic.Int32
		dispatcher := newDHCPV6ReplyDispatcher()
		dispatcher.newServer = func(context.Context) (net.PacketConn, error) {
			if attempts.Add(1) == 1 {
				return dead, nil
			}
			return nil, errors.New("injected: ENODEV")
		}

		client := newFakeConn()
		relay := &dhcpV6Relay{ifaceName: "backoff-test", kernelName: "lo"}
		allowed := []*net.UDPAddr{{IP: net.ParseIP("2001:db8::1"), Port: 547}}
		_, release, err := dispatcher.register(context.Background(), relay, client, allowed, []byte("backoff-test"))
		if err != nil {
			t.Fatalf("register: %v", err)
		}

		select {
		case <-minuteReached:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for simulated 1 minute of restart backoff")
		}

		// Last target release must cancel the blocked restart immediately.
		release()
		close(releaseGate)

		mu.Lock()
		gotDelays := append([]time.Duration(nil), delays...)
		mu.Unlock()

		// A fixed 10ms loop would execute ~6000 retries in 1 minute; capped
		// exponential backoff (10ms..5s) takes ~20 attempts.
		if len(gotDelays) == 0 || gotDelays[0] != dhcpV6RestartInitialBackoff {
			t.Fatalf("first backoff delay = %v, want prompt %v", gotDelays, dhcpV6RestartInitialBackoff)
		}
		if len(gotDelays) > 40 {
			t.Fatalf("restart attempted %d retries in simulated minute, want <= 40 with capped backoff (#20779)", len(gotDelays))
		}
		if gotDelays[len(gotDelays)-1] != dhcpV6RestartMaxBackoff {
			t.Fatalf("final backoff delay = %v, want cap %v", gotDelays[len(gotDelays)-1], dhcpV6RestartMaxBackoff)
		}
	})

	t.Run("recovers after transient failures and delivers working replacement to existing writer", func(t *testing.T) {
		dhcpV6RestartWaitFn = func(ctx context.Context, _ time.Duration) bool {
			return ctx.Err() == nil
		}

		dead := newFakeConn()
		dead.readErr = errors.New("dead upstream socket")
		replacement := newFakeConn()
		var attempts atomic.Int32
		dispatcher := newDHCPV6ReplyDispatcher()
		dispatcher.newServer = func(context.Context) (net.PacketConn, error) {
			n := attempts.Add(1)
			if n == 1 {
				return dead, nil
			}
			if n <= 4 {
				return nil, errors.New("injected: transient reopen failure")
			}
			return replacement, nil
		}

		client := newFakeConn()
		relay := &dhcpV6Relay{ifaceName: "recover-test", kernelName: "lo"}
		allowed := []*net.UDPAddr{{IP: net.ParseIP("2001:db8::2"), Port: 547}}
		shared, release, err := dispatcher.register(context.Background(), relay, client, allowed, []byte("recover-test"))
		if err != nil {
			t.Fatalf("register: %v", err)
		}
		defer release()

		deadline := time.Now().Add(2 * time.Second)
		for replacement.readCalls.Load() == 0 && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
		}
		if replacement.readCalls.Load() == 0 {
			t.Fatalf("dispatcher never recovered replacement after transient failures (attempts=%d)", attempts.Load())
		}
		if _, err := shared.WriteTo([]byte("ok"), allowed[0]); err != nil {
			t.Fatalf("existing shared writer failed after recovery: %v", err)
		}
		if replacement.writeCount() != 1 {
			t.Fatalf("replacement writeCount = %d, want 1", replacement.writeCount())
		}
	})
}
