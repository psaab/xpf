package dhcp

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv6"
	"github.com/insomniacslk/dhcp/dhcpv6/nclient6"
)

type retransmitTestPacket struct {
	data []byte
	from net.Addr
}

// retransmitTestConn is an in-memory net.PacketConn for deterministic DHCPv6
// retransmission tests (#19383). Every outbound packet is decoded from raw wire
// bytes so tests assert the exact bytes put on the wire (TransactionID and
// OptElapsedTime).
type retransmitTestConn struct {
	incoming chan retransmitTestPacket
	closed   chan struct{}
	once     sync.Once

	mu       sync.Mutex
	sent     []*dhcpv6.Message
	onWrite  func(attempt int, msg *dhcpv6.Message)
	readHook func()
}

func newRetransmitTestConn(onWrite func(attempt int, msg *dhcpv6.Message)) *retransmitTestConn {
	return &retransmitTestConn{
		incoming: make(chan retransmitTestPacket, 32),
		closed:   make(chan struct{}),
		onWrite:  onWrite,
	}
}

func (c *retransmitTestConn) inject(msg *dhcpv6.Message) {
	c.incoming <- retransmitTestPacket{
		data: msg.ToBytes(),
		from: &net.UDPAddr{IP: net.ParseIP("fe80::2"), Port: dhcpv6.DefaultServerPort},
	}
}

func (c *retransmitTestConn) sentMessages() []*dhcpv6.Message {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]*dhcpv6.Message, len(c.sent))
	copy(out, c.sent)
	return out
}

func (c *retransmitTestConn) ReadFrom(buf []byte) (int, net.Addr, error) {
	c.mu.Lock()
	hook := c.readHook
	c.mu.Unlock()
	if hook != nil {
		hook()
	}
	select {
	case pkt := <-c.incoming:
		return copy(buf, pkt.data), pkt.from, nil
	case <-c.closed:
		return 0, nil, net.ErrClosed
	}
}

func (c *retransmitTestConn) WriteTo(data []byte, _ net.Addr) (int, error) {
	parsed, err := dhcpv6.FromBytes(data)
	if err != nil {
		return 0, err
	}
	msg, ok := parsed.(*dhcpv6.Message)
	if !ok {
		return 0, errors.New("outbound packet was not a DHCPv6 message")
	}
	c.mu.Lock()
	c.sent = append(c.sent, msg)
	attempt := len(c.sent)
	cb := c.onWrite
	c.mu.Unlock()
	if cb != nil {
		cb(attempt, msg)
	}
	return len(data), nil
}

func (c *retransmitTestConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return nil
}

func (*retransmitTestConn) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv6loopback, Port: dhcpv6.DefaultClientPort}
}

func (*retransmitTestConn) SetDeadline(time.Time) error      { return nil }
func (*retransmitTestConn) SetReadDeadline(time.Time) error  { return nil }
func (*retransmitTestConn) SetWriteDeadline(time.Time) error { return nil }

func newTestNClient6(t *testing.T, conn net.PacketConn, hw net.HardwareAddr) *nclient6.Client {
	t.Helper()
	client, err := nclient6.NewWithConn(conn, hw,
		nclient6.WithRetry(1),
		nclient6.WithTimeout(v6ClientStepTimeout),
	)
	if err != nil {
		t.Fatalf("create nclient6: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })
	return client
}

func testV6ReplyFor(req *dhcpv6.Message, serverID dhcpv6.DUID, addr string) *dhcpv6.Message {
	mods := []dhcpv6.Modifier{
		dhcpv6.WithClientID(req.Options.ClientID()),
		dhcpv6.WithServerID(serverID),
	}
	if iana := req.Options.OneIANA(); iana != nil {
		mods = append(mods, dhcpv6.WithIANA(*acceptanceV6Address(addr)), dhcpv6.WithIAID(iana.IaId))
	}
	reply, err := dhcpv6.NewMessage(mods...)
	if err != nil {
		panic(err)
	}
	reply.MessageType = dhcpv6.MessageTypeReply
	reply.TransactionID = req.TransactionID
	return reply
}

// testVirtualTimerClock gives deterministic zero-sleep control over
// v6RetransmitPolicy. Each call to after(d) records d and returns a channel;
// firing a step advances the virtual clock by d before closing that channel.
type testVirtualTimerClock struct {
	mu      sync.Mutex
	cur     time.Time
	waits   []time.Duration
	stepChs []chan time.Time
	armed   chan int
}

func newTestVirtualTimerClock() *testVirtualTimerClock {
	return &testVirtualTimerClock{
		cur:   time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC),
		armed: make(chan int, 64),
	}
}

func (c *testVirtualTimerClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cur
}

func (c *testVirtualTimerClock) advance(d time.Duration) {
	c.mu.Lock()
	c.cur = c.cur.Add(d)
	c.mu.Unlock()
}

func (c *testVirtualTimerClock) after(d time.Duration) <-chan time.Time {
	ch := make(chan time.Time, 1)
	c.mu.Lock()
	c.waits = append(c.waits, d)
	c.stepChs = append(c.stepChs, ch)
	idx := len(c.stepChs) - 1
	c.mu.Unlock()
	c.armed <- idx
	return ch
}

func (c *testVirtualTimerClock) waitArmedAndFire(t *testing.T, wantIdx int) time.Duration {
	t.Helper()
	select {
	case idx := <-c.armed:
		if idx != wantIdx {
			t.Fatalf("armed step index = %d, want %d", idx, wantIdx)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for step %d timer to arm", wantIdx)
	}
	c.mu.Lock()
	d := c.waits[wantIdx]
	c.cur = c.cur.Add(d)
	now := c.cur
	ch := c.stepChs[wantIdx]
	c.mu.Unlock()
	ch <- now
	return d
}

func (c *testVirtualTimerClock) waitArmed(t *testing.T, wantIdx int) time.Duration {
	t.Helper()
	select {
	case idx := <-c.armed:
		if idx != wantIdx {
			t.Fatalf("armed step index = %d, want %d", idx, wantIdx)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for step %d timer to arm", wantIdx)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.waits[wantIdx]
}

func (c *testVirtualTimerClock) recordedWaits() []time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]time.Duration, len(c.waits))
	copy(out, c.waits)
	return out
}

func waitMsgOrDone[T any](t *testing.T, label string, ch <-chan *dhcpv6.Message, done <-chan T) *dhcpv6.Message {
	t.Helper()
	select {
	case m := <-ch:
		return m
	case r := <-done:
		t.Fatalf("exchange returned early (%v) before %s", r, label)
		return nil
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for %s", label)
		return nil
	}
}

func waitSignalOrDone[T any](t *testing.T, label string, ch <-chan struct{}, done <-chan T) {
	t.Helper()
	select {
	case <-ch:
	case r := <-done:
		t.Fatalf("exchange returned early (%v) before %s", r, label)
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for %s", label)
	}
}

func waitDoneOrTimeout[T any](t *testing.T, label string, done <-chan T) T {
	t.Helper()
	select {
	case r := <-done:
		return r
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for %s", label)
		var zero T
		return zero
	}
}

func TestV6ElapsedTimeClampAndWireEncoding19383(t *testing.T) {
	cases := []struct {
		name     string
		in       time.Duration
		wantDur  time.Duration
		wantWire uint16
	}{
		{name: "negative", in: -5 * time.Second, wantDur: 0, wantWire: 0},
		{name: "zero", in: 0, wantDur: 0, wantWire: 0},
		{name: "sub-centisecond truncates", in: 9 * time.Millisecond, wantDur: 0, wantWire: 0},
		{name: "one centisecond", in: 15 * time.Millisecond, wantDur: 10 * time.Millisecond, wantWire: 1},
		{name: "one second", in: time.Second, wantDur: time.Second, wantWire: 100},
		{name: "exact max 0xffff", in: 655350 * time.Millisecond, wantDur: 655350 * time.Millisecond, wantWire: 0xffff},
		{name: "rounding boundary would overflow uint16 without clamp", in: 655355 * time.Millisecond, wantDur: 655350 * time.Millisecond, wantWire: 0xffff},
		{name: "far past max saturates at 0xffff", in: 24 * time.Hour, wantDur: 655350 * time.Millisecond, wantWire: 0xffff},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := v6ClampElapsedTime(tc.in)
			if got != tc.wantDur {
				t.Fatalf("v6ClampElapsedTime(%v) = %v, want %v", tc.in, got, tc.wantDur)
			}
			opt := dhcpv6.OptElapsedTime(got)
			wire := opt.ToBytes()
			if len(wire) != 2 {
				t.Fatalf("wire length = %d, want 2", len(wire))
			}
			if u16 := binary.BigEndian.Uint16(wire); u16 != tc.wantWire {
				t.Fatalf("wire uint16 = 0x%04x, want 0x%04x", u16, tc.wantWire)
			}
		})
	}

	msg, err := dhcpv6.NewMessage()
	if err != nil {
		t.Fatalf("NewMessage: %v", err)
	}
	origXID := msg.TransactionID
	msg.AddOption(dhcpv6.OptElapsedTime(0))
	msg.AddOption(dhcpv6.OptElapsedTime(time.Second))
	msg.Options.Del(dhcpv6.OptionElapsedTime)
	v6SetElapsedTime(msg, 3*time.Second)
	v6SetElapsedTime(msg, 7*time.Second)

	if msg.TransactionID != origXID {
		t.Fatalf("TransactionID changed: got %s, want %s", msg.TransactionID, origXID)
	}
	if opts := msg.GetOption(dhcpv6.OptionElapsedTime); len(opts) != 1 {
		t.Fatalf("OptionElapsedTime count = %d, want 1", len(opts))
	}
	if got := msg.Options.ElapsedTime(); got != 7*time.Second {
		t.Fatalf("ElapsedTime = %v, want 7s", got)
	}
}

func TestV6RetransmitPolicyBackoffSchedule19383(t *testing.T) {
	sol := v6SolicitRetransmitPolicy()
	for i := 0; i < 64; i++ {
		rt := sol.initialRT(true)
		if rt <= v6SolicitIRT || rt > v6SolicitIRT+v6SolicitIRT/10 {
			t.Fatalf("SOLICIT initialRT = %v, want in (%v, %v]", rt, v6SolicitIRT, v6SolicitIRT+v6SolicitIRT/10)
		}
	}

	req := v6RequestRetransmitPolicy()
	req.randUnit = func() float64 { return 0 }
	rt := req.initialRT(false)
	want := []time.Duration{
		1 * time.Second,
		2 * time.Second,
		4 * time.Second,
		8 * time.Second,
		16 * time.Second,
		30 * time.Second,
		30 * time.Second,
	}
	for i, w := range want {
		if rt != w {
			t.Fatalf("REQUEST step %d RT = %v, want %v", i, rt, w)
		}
		rt = req.nextRT(rt)
	}

	if got := v6RenewRetransmitPolicy(false); got.irt != 10*time.Second || got.mrt != 600*time.Second {
		t.Fatalf("RENEW policy = %+v, want IRT=10s MRT=600s", got)
	}
	if got := v6RenewRetransmitPolicy(true); got.irt != 10*time.Second || got.mrt != 600*time.Second {
		t.Fatalf("REBIND policy = %+v, want IRT=10s MRT=600s", got)
	}
	if got := v6InfoRequestRetransmitPolicy(); got.irt != time.Second || got.mrt != 3600*time.Second {
		t.Fatalf("INFO-REQUEST policy = %+v, want IRT=1s MRT=3600s", got)
	}
}

func TestV6AcquireFirstRTCollectsMultipleAdvertisesAndImmediateShortcuts19383(t *testing.T) {
	hw := net.HardwareAddr{0x02, 0, 0, 0, 0, 0x11}
	clientDUID := acceptanceV6DUID(0x11)
	mods := []dhcpv6.Modifier{dhcpv6.WithClientID(clientDUID)}

	t.Run("collects multiple advertises during first RT and picks highest preference", func(t *testing.T) {
		clk := newTestVirtualTimerClock()
		solicitSent := make(chan struct{}, 1)
		requestSent := make(chan *dhcpv6.Message, 1)
		// Synchronize deterministically without sleep: push 2 valid Advertises
		// followed by 6 unmatched packets (wrong ClientID, same XID). Because
		// nclient6's per-XID channel buffer is 5, ReadFrom reaching packet #9
		// proves SendAndRead's matcher has already processed both Advertises.
		var readCount int
		bothProcessed := make(chan struct{})
		var closeProcessed sync.Once

		var conn *retransmitTestConn
		conn = newRetransmitTestConn(func(_ int, msg *dhcpv6.Message) {
			switch msg.MessageType {
			case dhcpv6.MessageTypeSolicit:
				conn.inject(acceptanceAdvertise(msg, acceptanceV6DUID(2), 10, "2606:4700::10"))
				conn.inject(acceptanceAdvertise(msg, acceptanceV6DUID(3), 200, "2606:4700::20"))
				for i := 0; i < 6; i++ {
					wrongClient := acceptanceAdvertise(msg, acceptanceV6DUID(4), 255, "2606:4700::99")
					wrongClient.UpdateOption(dhcpv6.OptClientID(acceptanceV6DUID(0xee)))
					conn.inject(wrongClient)
				}
				solicitSent <- struct{}{}
			case dhcpv6.MessageTypeRequest:
				requestSent <- msg
				conn.inject(testV6ReplyFor(msg, msg.Options.ServerID(), "2606:4700::20"))
			}
		})
		conn.readHook = func() {
			readCount++
			if readCount >= 9 {
				closeProcessed.Do(func() { close(bothProcessed) })
			}
		}

		client := newTestNClient6(t, conn, hw)
		solPolicy := v6SolicitRetransmitPolicy()
		solPolicy.now = clk.now
		solPolicy.after = clk.after
		solPolicy.randUnit = func() float64 { return 0 }

		reqPolicy := v6RequestRetransmitPolicy()
		reqPolicy.now = clk.now
		reqPolicy.after = clk.after
		reqPolicy.randUnit = func() float64 { return 0 }

		type res struct {
			msg *dhcpv6.Message
			err error
		}
		done := make(chan res, 1)
		go func() {
			m, err := v6AcquireWithPolicy(context.Background(), client, mods, solPolicy, reqPolicy)
			done <- res{m, err}
		}()

		waitSignalOrDone(t, "SOLICIT #0 send", solicitSent, done)
		waitSignalOrDone(t, "both Advertises processed", bothProcessed, done)
		select {
		case req := <-requestSent:
			t.Fatalf("REQUEST sent before first RT elapsed: %v", req)
		default:
		}

		if d := clk.waitArmedAndFire(t, 0); d != time.Second {
			t.Fatalf("first RT wait = %v, want 1s", d)
		}

		r := waitDoneOrTimeout(t, "v6AcquireWithPolicy result", done)
		if r.err != nil {
			t.Fatalf("v6AcquireWithPolicy failed: %v", r.err)
		}
		if !sameDUID(r.msg.Options.ServerID(), acceptanceV6DUID(3)) {
			t.Fatalf("Reply server = %v, want Preference-200 server %v", r.msg.Options.ServerID(), acceptanceV6DUID(3))
		}
		sent := conn.sentMessages()
		if len(sent) != 2 || sent[0].MessageType != dhcpv6.MessageTypeSolicit || sent[1].MessageType != dhcpv6.MessageTypeRequest {
			t.Fatalf("sent messages = %v, want [SOLICIT, REQUEST]", sent)
		}
		if sent[0].Options.ElapsedTime() != 0 {
			t.Fatalf("SOLICIT #1 ElapsedTime = %v, want 0", sent[0].Options.ElapsedTime())
		}
	})

	t.Run("preference 255 accepted immediately without waiting for first RT", func(t *testing.T) {
		neverFire := func(time.Duration) <-chan time.Time { return make(chan time.Time) }
		var conn *retransmitTestConn
		conn = newRetransmitTestConn(func(_ int, msg *dhcpv6.Message) {
			switch msg.MessageType {
			case dhcpv6.MessageTypeSolicit:
				conn.inject(acceptanceAdvertise(msg, acceptanceV6DUID(2), 10, "2606:4700::10"))
				conn.inject(acceptanceAdvertise(msg, acceptanceV6DUID(9), 255, "2606:4700::90"))
			case dhcpv6.MessageTypeRequest:
				conn.inject(testV6ReplyFor(msg, msg.Options.ServerID(), "2606:4700::90"))
			}
		})
		client := newTestNClient6(t, conn, hw)
		solPolicy := v6SolicitRetransmitPolicy()
		solPolicy.after = neverFire
		reqPolicy := v6RequestRetransmitPolicy()
		reqPolicy.after = neverFire

		reply, err := v6AcquireWithPolicy(context.Background(), client, mods, solPolicy, reqPolicy)
		if err != nil {
			t.Fatalf("v6AcquireWithPolicy failed: %v", err)
		}
		if !sameDUID(reply.Options.ServerID(), acceptanceV6DUID(9)) {
			t.Fatalf("Reply server = %v, want Preference-255 server", reply.Options.ServerID())
		}
	})

	t.Run("rapid commit reply accepted immediately without waiting for first RT", func(t *testing.T) {
		neverFire := func(time.Duration) <-chan time.Time { return make(chan time.Time) }
		var conn *retransmitTestConn
		conn = newRetransmitTestConn(func(_ int, msg *dhcpv6.Message) {
			if msg.MessageType == dhcpv6.MessageTypeSolicit {
				reply := testV6ReplyFor(msg, acceptanceV6DUID(7), "2606:4700::70")
				dhcpv6.WithRapidCommit(reply)
				conn.inject(reply)
			}
		})
		client := newTestNClient6(t, conn, hw)
		solPolicy := v6SolicitRetransmitPolicy()
		solPolicy.after = neverFire
		reqPolicy := v6RequestRetransmitPolicy()
		reqPolicy.after = neverFire

		reply, err := v6AcquireWithPolicy(context.Background(), client, mods, solPolicy, reqPolicy)
		if err != nil {
			t.Fatalf("v6AcquireWithPolicy rapid-commit failed: %v", err)
		}
		if !sameDUID(reply.Options.ServerID(), acceptanceV6DUID(7)) {
			t.Fatalf("Reply server = %v, want rapid-commit server", reply.Options.ServerID())
		}
		if sent := conn.sentMessages(); len(sent) != 1 || sent[0].MessageType != dhcpv6.MessageTypeSolicit {
			t.Fatalf("sent messages = %v, want single SOLICIT", sent)
		}
	})
}

func TestV6AcquireRetransmitsSolicitSameXIDAndAcceptsDelayedAdvertise19383(t *testing.T) {
	hw := net.HardwareAddr{0x02, 0, 0, 0, 0, 0x22}
	clientDUID := acceptanceV6DUID(0x22)
	mods := []dhcpv6.Modifier{dhcpv6.WithClientID(clientDUID)}

	t.Run("delayed advertise after first RT accepted immediately on same XID", func(t *testing.T) {
		clk := newTestVirtualTimerClock()
		solicitSeen := make(chan *dhcpv6.Message, 8)
		var firstSolicit *dhcpv6.Message

		var conn *retransmitTestConn
		conn = newRetransmitTestConn(func(attempt int, msg *dhcpv6.Message) {
			switch msg.MessageType {
			case dhcpv6.MessageTypeSolicit:
				solicitSeen <- msg
				if firstSolicit == nil {
					firstSolicit = msg
				}
				// Silent during RT_0 and RT_1; on the 3rd SOLICIT (RT_2),
				// answer with a Preference-50 ADVERTISE built against the
				// FIRST SOLICIT's TransactionID. Because post-RT_0 acceptance
				// is immediate per RFC 8415 §18.2.1, RT_2 timer is never fired.
				if attempt == 3 {
					conn.inject(acceptanceAdvertise(firstSolicit, acceptanceV6DUID(5), 50, "2606:4700::55"))
				}
			case dhcpv6.MessageTypeRequest:
				conn.inject(testV6ReplyFor(msg, msg.Options.ServerID(), "2606:4700::55"))
			}
		})
		client := newTestNClient6(t, conn, hw)

		solPolicy := v6SolicitRetransmitPolicy()
		solPolicy.now = clk.now
		solPolicy.after = clk.after
		solPolicy.randUnit = func() float64 { return 0 }

		reqPolicy := v6RequestRetransmitPolicy()
		reqPolicy.now = clk.now
		reqPolicy.after = clk.after
		reqPolicy.randUnit = func() float64 { return 0 }

		type res struct {
			msg *dhcpv6.Message
			err error
		}
		done := make(chan res, 1)
		go func() {
			m, err := v6AcquireWithPolicy(context.Background(), client, mods, solPolicy, reqPolicy)
			done <- res{m, err}
		}()

		sol0 := waitMsgOrDone(t, "SOLICIT #0", solicitSeen, done)
		if d := clk.waitArmedAndFire(t, 0); d != 1*time.Second {
			t.Fatalf("RT_0 = %v, want 1s", d)
		}
		sol1 := waitMsgOrDone(t, "SOLICIT #1 (retransmit after first RT)", solicitSeen, done)
		if d := clk.waitArmedAndFire(t, 1); d != 2*time.Second {
			t.Fatalf("RT_1 = %v, want 2s", d)
		}
		sol2 := waitMsgOrDone(t, "SOLICIT #2 (retransmit after second RT)", solicitSeen, done)
		// Note: we deliberately do NOT fire step 2 (RT_2 = 4s); the delayed
		// Preference-50 ADVERTISE must be accepted immediately without waiting
		// out RT_2.

		select {
		case r := <-done:
			if r.err != nil {
				t.Fatalf("v6AcquireWithPolicy failed: %v", r.err)
			}
			if !sameDUID(r.msg.Options.ServerID(), acceptanceV6DUID(5)) {
				t.Fatalf("Reply server = %v, want delayed server %v", r.msg.Options.ServerID(), acceptanceV6DUID(5))
			}
		case <-time.After(2 * time.Second):
			t.Fatal("v6AcquireWithPolicy stalled instead of accepting post-RT0 ADVERTISE immediately")
		}

		// Verify identical TransactionID across all 3 SOLICITs and monotonic
		// Elapsed Time (0s -> 1s -> 3s).
		if sol1.TransactionID != sol0.TransactionID || sol2.TransactionID != sol0.TransactionID {
			t.Fatalf("SOLICIT TransactionID drifted: %s, %s, %s", sol0.TransactionID, sol1.TransactionID, sol2.TransactionID)
		}
		wantElapsed := []time.Duration{0, 1 * time.Second, 3 * time.Second}
		for i, sol := range []*dhcpv6.Message{sol0, sol1, sol2} {
			if got := sol.Options.ElapsedTime(); got != wantElapsed[i] {
				t.Fatalf("SOLICIT #%d ElapsedTime = %v, want %v", i, got, wantElapsed[i])
			}
			if n := len(sol.GetOption(dhcpv6.OptionElapsedTime)); n != 1 {
				t.Fatalf("SOLICIT #%d OptionElapsedTime count = %d, want 1", i, n)
			}
		}
		waits := clk.recordedWaits()
		if len(waits) < 3 || waits[0] != 1*time.Second || waits[1] != 2*time.Second || waits[2] != 4*time.Second {
			t.Fatalf("SOLICIT RT schedule = %v, want prefix [1s, 2s, 4s]", waits)
		}
	})

	t.Run("delayed rapid-commit reply after first RT accepted immediately on same XID", func(t *testing.T) {
		clk := newTestVirtualTimerClock()
		solicitSeen := make(chan *dhcpv6.Message, 4)
		var firstSolicit *dhcpv6.Message

		var conn *retransmitTestConn
		conn = newRetransmitTestConn(func(_ int, msg *dhcpv6.Message) {
			if msg.MessageType == dhcpv6.MessageTypeSolicit {
				solicitSeen <- msg
				if firstSolicit == nil {
					firstSolicit = msg
					return
				}
				reply := testV6ReplyFor(firstSolicit, acceptanceV6DUID(8), "2606:4700::88")
				dhcpv6.WithRapidCommit(reply)
				conn.inject(reply)
			}
		})
		client := newTestNClient6(t, conn, hw)

		solPolicy := v6SolicitRetransmitPolicy()
		solPolicy.now = clk.now
		solPolicy.after = clk.after
		solPolicy.randUnit = func() float64 { return 0 }

		reqPolicy := v6RequestRetransmitPolicy()
		reqPolicy.now = clk.now
		reqPolicy.after = clk.after
		reqPolicy.randUnit = func() float64 { return 0 }

		type res struct {
			msg *dhcpv6.Message
			err error
		}
		done := make(chan res, 1)
		go func() {
			m, err := v6AcquireWithPolicy(context.Background(), client, mods, solPolicy, reqPolicy)
			done <- res{m, err}
		}()

		sol0 := waitMsgOrDone(t, "SOLICIT #0", solicitSeen, done)
		clk.waitArmedAndFire(t, 0)
		sol1 := waitMsgOrDone(t, "SOLICIT #1 (retransmit after first RT)", solicitSeen, done)
		r := waitDoneOrTimeout(t, "delayed rapid-commit result", done)
		if r.err != nil {
			t.Fatalf("delayed rapid-commit failed: %v", r.err)
		}
		if sol1.TransactionID != sol0.TransactionID {
			t.Fatalf("retransmitted SOLICIT XID = %s, want %s", sol1.TransactionID, sol0.TransactionID)
		}
		if sol1.Options.ElapsedTime() != time.Second {
			t.Fatalf("retransmitted SOLICIT ElapsedTime = %v, want 1s", sol1.Options.ElapsedTime())
		}
		if !sameDUID(r.msg.Options.ServerID(), acceptanceV6DUID(8)) {
			t.Fatalf("Reply server = %v, want delayed rapid-commit server", r.msg.Options.ServerID())
		}
	})

	t.Run("distinct solicit exchanges draw a fresh XID and reset ElapsedTime to 0", func(t *testing.T) {
		runExchange := func(addr string) (*dhcpv6.Message, *dhcpv6.Message) {
			t.Helper()
			clk := newTestVirtualTimerClock()
			solicitSeen := make(chan *dhcpv6.Message, 4)
			var firstSol *dhcpv6.Message

			var conn *retransmitTestConn
			conn = newRetransmitTestConn(func(_ int, msg *dhcpv6.Message) {
				if msg.MessageType == dhcpv6.MessageTypeSolicit {
					solicitSeen <- msg
					if firstSol == nil {
						firstSol = msg
						return
					}
					reply := testV6ReplyFor(firstSol, acceptanceV6DUID(8), addr)
					dhcpv6.WithRapidCommit(reply)
					conn.inject(reply)
				}
			})
			client := newTestNClient6(t, conn, hw)
			solPolicy := v6SolicitRetransmitPolicy()
			solPolicy.now = clk.now
			solPolicy.after = clk.after
			solPolicy.randUnit = func() float64 { return 0 }

			done := make(chan error, 1)
			go func() {
				_, err := v6AcquireWithPolicy(context.Background(), client, mods, solPolicy, v6RequestRetransmitPolicy())
				done <- err
			}()

			s0 := waitMsgOrDone(t, "SOLICIT #0", solicitSeen, done)
			clk.waitArmedAndFire(t, 0)
			s1 := waitMsgOrDone(t, "SOLICIT #1", solicitSeen, done)
			if err := waitDoneOrTimeout(t, "solicit exchange result", done); err != nil {
				t.Fatalf("v6AcquireWithPolicy failed: %v", err)
			}
			return s0, s1
		}

		ex1Sol0, ex1Sol1 := runExchange("2606:4700::81")
		ex2Sol0, ex2Sol1 := runExchange("2606:4700::82")

		if ex1Sol1.TransactionID != ex1Sol0.TransactionID {
			t.Fatalf("exchange 1 retransmit XID drifted: %s vs %s", ex1Sol0.TransactionID, ex1Sol1.TransactionID)
		}
		if ex2Sol1.TransactionID != ex2Sol0.TransactionID {
			t.Fatalf("exchange 2 retransmit XID drifted: %s vs %s", ex2Sol0.TransactionID, ex2Sol1.TransactionID)
		}
		if ex2Sol0.TransactionID == ex1Sol0.TransactionID {
			t.Fatalf("consecutive solicit exchanges reused TransactionID %s", ex1Sol0.TransactionID)
		}
		if ex1Sol0.Options.ElapsedTime() != 0 || ex1Sol1.Options.ElapsedTime() != time.Second {
			t.Fatalf("exchange 1 ElapsedTime = %v -> %v, want 0 -> 1s",
				ex1Sol0.Options.ElapsedTime(), ex1Sol1.Options.ElapsedTime())
		}
		if ex2Sol0.Options.ElapsedTime() != 0 || ex2Sol1.Options.ElapsedTime() != time.Second {
			t.Fatalf("exchange 2 ElapsedTime = %v -> %v, want 0 -> 1s",
				ex2Sol0.Options.ElapsedTime(), ex2Sol1.Options.ElapsedTime())
		}
	})
}

func TestV6AcquireSolicitElapsedTimeCapsAtFFFF19383(t *testing.T) {
	hw := net.HardwareAddr{0x02, 0, 0, 0, 0, 0x33}
	clientDUID := acceptanceV6DUID(0x33)
	mods := []dhcpv6.Modifier{dhcpv6.WithClientID(clientDUID)}
	clk := newTestVirtualTimerClock()
	solicitSeen := make(chan *dhcpv6.Message, 8)

	var conn *retransmitTestConn
	conn = newRetransmitTestConn(func(attempt int, msg *dhcpv6.Message) {
		if msg.MessageType == dhcpv6.MessageTypeSolicit {
			solicitSeen <- msg
			if attempt == 3 {
				reply := testV6ReplyFor(msg, acceptanceV6DUID(6), "2606:4700::66")
				dhcpv6.WithRapidCommit(reply)
				conn.inject(reply)
			}
		}
	})
	client := newTestNClient6(t, conn, hw)

	solPolicy := v6SolicitRetransmitPolicy()
	solPolicy.now = clk.now
	solPolicy.after = clk.after
	solPolicy.randUnit = func() float64 { return 0 }

	done := make(chan error, 1)
	go func() {
		_, err := v6AcquireWithPolicy(context.Background(), client, mods, solPolicy, v6RequestRetransmitPolicy())
		done <- err
	}()

	sol0 := waitMsgOrDone(t, "SOLICIT #0", solicitSeen, done)
	// Jump virtual clock past 655.35s before firing RT_0, then again past 1000s.
	clk.advance(700 * time.Second)
	clk.waitArmedAndFire(t, 0)
	sol1 := waitMsgOrDone(t, "SOLICIT #1", solicitSeen, done)
	clk.advance(500 * time.Second)
	clk.waitArmedAndFire(t, 1)
	sol2 := waitMsgOrDone(t, "SOLICIT #2", solicitSeen, done)

	if err := waitDoneOrTimeout(t, "v6AcquireWithPolicy result", done); err != nil {
		t.Fatalf("v6AcquireWithPolicy failed: %v", err)
	}
	if sol0.TransactionID != sol1.TransactionID || sol0.TransactionID != sol2.TransactionID {
		t.Fatalf("SOLICIT TransactionID changed across retries")
	}
	if sol0.Options.ElapsedTime() != 0 {
		t.Fatalf("SOLICIT #0 ElapsedTime = %v, want 0", sol0.Options.ElapsedTime())
	}
	if sol1.Options.ElapsedTime() != v6MaxElapsedTime {
		t.Fatalf("SOLICIT #1 ElapsedTime = %v, want saturated %v (0xffff)", sol1.Options.ElapsedTime(), v6MaxElapsedTime)
	}
	if sol2.Options.ElapsedTime() != v6MaxElapsedTime {
		t.Fatalf("SOLICIT #2 ElapsedTime = %v, want saturated %v (0xffff)", sol2.Options.ElapsedTime(), v6MaxElapsedTime)
	}
}

func TestV6AcquireRequestRetransmitsSameXIDAndUpdatesElapsedTime19383(t *testing.T) {
	hw := net.HardwareAddr{0x02, 0, 0, 0, 0, 0x44}
	clientDUID := acceptanceV6DUID(0x44)
	mods := []dhcpv6.Modifier{dhcpv6.WithClientID(clientDUID)}

	t.Run("request retries preserve XID and advance ElapsedTime", func(t *testing.T) {
		clk := newTestVirtualTimerClock()
		solSeen := make(chan *dhcpv6.Message, 2)
		reqSeen := make(chan *dhcpv6.Message, 8)
		var reqCount int

		var conn *retransmitTestConn
		conn = newRetransmitTestConn(func(_ int, msg *dhcpv6.Message) {
			switch msg.MessageType {
			case dhcpv6.MessageTypeSolicit:
				solSeen <- msg
				// Preference 255 skips RT_0 wait immediately into REQUEST.
				conn.inject(acceptanceAdvertise(msg, acceptanceV6DUID(4), 255, "2606:4700::44"))
			case dhcpv6.MessageTypeRequest:
				reqCount++
				reqSeen <- msg
				if reqCount == 3 {
					conn.inject(testV6ReplyFor(msg, msg.Options.ServerID(), "2606:4700::44"))
				}
			}
		})
		client := newTestNClient6(t, conn, hw)

		solPolicy := v6SolicitRetransmitPolicy()
		solPolicy.now = clk.now
		solPolicy.after = clk.after
		solPolicy.randUnit = func() float64 { return 0 }

		reqPolicy := v6RequestRetransmitPolicy()
		reqPolicy.now = clk.now
		reqPolicy.after = clk.after
		reqPolicy.randUnit = func() float64 { return 0 }

		done := make(chan error, 1)
		go func() {
			_, err := v6AcquireWithPolicy(context.Background(), client, mods, solPolicy, reqPolicy)
			done <- err
		}()

		// Step 0 is SOLICIT's armed timer (never fired because Preference 255
		// resolved immediately); consume its arm signal so request step indices
		// line up cleanly.
		clk.waitArmed(t, 0)
		sol0 := waitMsgOrDone(t, "SOLICIT #0", solSeen, done)
		r0 := waitMsgOrDone(t, "REQUEST #0", reqSeen, done)
		if d := clk.waitArmedAndFire(t, 1); d != 1*time.Second {
			t.Fatalf("REQUEST RT_0 = %v, want 1s", d)
		}
		r1 := waitMsgOrDone(t, "REQUEST #1", reqSeen, done)
		if d := clk.waitArmedAndFire(t, 2); d != 2*time.Second {
			t.Fatalf("REQUEST RT_1 = %v, want 2s", d)
		}
		r2 := waitMsgOrDone(t, "REQUEST #2", reqSeen, done)

		if err := waitDoneOrTimeout(t, "v6AcquireWithPolicy result", done); err != nil {
			t.Fatalf("v6AcquireWithPolicy failed: %v", err)
		}
		if r0.TransactionID == sol0.TransactionID {
			t.Fatalf("REQUEST reused SOLICIT TransactionID %s", sol0.TransactionID)
		}
		if r0.TransactionID != r1.TransactionID || r0.TransactionID != r2.TransactionID {
			t.Fatalf("REQUEST TransactionID drifted: %s, %s, %s", r0.TransactionID, r1.TransactionID, r2.TransactionID)
		}
		want := []time.Duration{0, 1 * time.Second, 3 * time.Second}
		for i, r := range []*dhcpv6.Message{r0, r1, r2} {
			if got := r.Options.ElapsedTime(); got != want[i] {
				t.Fatalf("REQUEST #%d ElapsedTime = %v, want %v", i, got, want[i])
			}
		}
	})

	t.Run("request stops after REQ_MAX_RC with ErrNoResponse", func(t *testing.T) {
		clk := newTestVirtualTimerClock()
		reqSeen := make(chan *dhcpv6.Message, v6RequestMRC+2)

		var conn *retransmitTestConn
		conn = newRetransmitTestConn(func(_ int, msg *dhcpv6.Message) {
			if msg.MessageType == dhcpv6.MessageTypeRequest {
				reqSeen <- msg
			}
		})
		client := newTestNClient6(t, conn, hw)

		reqMsg, err := buildV6RequestMessage(hw, &Lease{v6ServerDUID: acceptanceV6DUID(4)}, true, false, mods, nil)
		if err != nil {
			t.Fatalf("buildV6RequestMessage: %v", err)
		}
		reqPolicy := v6RequestRetransmitPolicy()
		reqPolicy.now = clk.now
		reqPolicy.after = clk.after
		reqPolicy.randUnit = func() float64 { return 0 }

		done := make(chan error, 1)
		go func() {
			_, err := v6SendAndRead(context.Background(), client, nclient6.AllDHCPRelayAgentsAndServers, reqMsg,
				v6RequestMatcher(reqMsg, acceptanceV6DUID(4)), reqPolicy)
			done <- err
		}()

		for i := 0; i < v6RequestMRC; i++ {
			waitMsgOrDone(t, "REQUEST", reqSeen, done)
			clk.waitArmedAndFire(t, i)
		}
		if err := waitDoneOrTimeout(t, "REQUEST exhaustion result", done); !errors.Is(err, nclient6.ErrNoResponse) {
			t.Fatalf("REQUEST exhaustion err = %v, want ErrNoResponse", err)
		}
		if got := len(conn.sentMessages()); got != v6RequestMRC {
			t.Fatalf("REQUEST transmission count = %d, want %d", got, v6RequestMRC)
		}
	})
}

func TestV6RenewRebindRequestInfoRequestRetransmitElapsedTime19383(t *testing.T) {
	hw := net.HardwareAddr{0x02, 0, 0, 0, 0, 0x55}
	clientDUID := acceptanceV6DUID(0x55)
	serverDUID := acceptanceV6DUID(0x09)
	mods := []dhcpv6.Modifier{dhcpv6.WithClientID(clientDUID)}
	prev := &Lease{
		Interface:    "wan0",
		Family:       AFInet6,
		v6ServerDUID: serverDUID,
	}

	tests := []struct {
		name        string
		build       func(t *testing.T) (*dhcpv6.Message, nclient6.Matcher, v6RetransmitPolicy)
		wantWaits   []time.Duration
		wantElapsed []time.Duration
	}{
		{
			name: "RENEW",
			build: func(t *testing.T) (*dhcpv6.Message, nclient6.Matcher, v6RetransmitPolicy) {
				msg, err := buildV6RenewMessage(hw, prev, nil, false, mods, []string{"ia-na"}, nil)
				if err != nil {
					t.Fatalf("buildV6RenewMessage(renew): %v", err)
				}
				return msg, v6RenewMatcher(nil, msg, prev, false), v6RenewRetransmitPolicy(false)
			},
			wantWaits:   []time.Duration{10 * time.Second, 20 * time.Second},
			wantElapsed: []time.Duration{0, 10 * time.Second, 30 * time.Second},
		},
		{
			name: "REBIND",
			build: func(t *testing.T) (*dhcpv6.Message, nclient6.Matcher, v6RetransmitPolicy) {
				msg, err := buildV6RenewMessage(hw, prev, nil, true, mods, []string{"ia-na"}, nil)
				if err != nil {
					t.Fatalf("buildV6RenewMessage(rebind): %v", err)
				}
				return msg, v6RenewMatcher(nil, msg, prev, true), v6RenewRetransmitPolicy(true)
			},
			wantWaits:   []time.Duration{10 * time.Second, 20 * time.Second},
			wantElapsed: []time.Duration{0, 10 * time.Second, 30 * time.Second},
		},
		{
			name: "REQUEST",
			build: func(t *testing.T) (*dhcpv6.Message, nclient6.Matcher, v6RetransmitPolicy) {
				msg, err := buildV6RequestMessage(hw, prev, true, false, mods, nil)
				if err != nil {
					t.Fatalf("buildV6RequestMessage: %v", err)
				}
				return msg, v6RequestMatcher(msg, serverDUID), v6RequestRetransmitPolicy()
			},
			wantWaits:   []time.Duration{1 * time.Second, 2 * time.Second},
			wantElapsed: []time.Duration{0, 1 * time.Second, 3 * time.Second},
		},
		{
			name: "INFORMATION-REQUEST",
			build: func(t *testing.T) (*dhcpv6.Message, nclient6.Matcher, v6RetransmitPolicy) {
				msg, err := dhcpv6.NewMessage(mods...)
				if err != nil {
					t.Fatalf("NewMessage: %v", err)
				}
				msg.MessageType = dhcpv6.MessageTypeInformationRequest
				return msg, v6StatelessMatcher(msg), v6InfoRequestRetransmitPolicy()
			},
			wantWaits:   []time.Duration{1 * time.Second, 2 * time.Second},
			wantElapsed: []time.Duration{0, 1 * time.Second, 3 * time.Second},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			clk := newTestVirtualTimerClock()
			sentCh := make(chan *dhcpv6.Message, 8)
			var conn *retransmitTestConn
			conn = newRetransmitTestConn(func(attempt int, msg *dhcpv6.Message) {
				sentCh <- msg
				if attempt == 3 {
					conn.inject(testV6ReplyFor(msg, serverDUID, "2606:4700::123"))
				}
			})
			client := newTestNClient6(t, conn, hw)
			msg, matcher, policy := tc.build(t)
			policy.now = clk.now
			policy.after = clk.after
			policy.randUnit = func() float64 { return 0 }

			done := make(chan error, 1)
			go func() {
				_, err := v6SendAndRead(context.Background(), client, nclient6.AllDHCPRelayAgentsAndServers, msg, matcher, policy)
				done <- err
			}()

			m0 := waitMsgOrDone(t, tc.name+" #0", sentCh, done)
			if d := clk.waitArmedAndFire(t, 0); d != tc.wantWaits[0] {
				t.Fatalf("RT_0 = %v, want %v", d, tc.wantWaits[0])
			}
			m1 := waitMsgOrDone(t, tc.name+" #1", sentCh, done)
			if d := clk.waitArmedAndFire(t, 1); d != tc.wantWaits[1] {
				t.Fatalf("RT_1 = %v, want %v", d, tc.wantWaits[1])
			}
			m2 := waitMsgOrDone(t, tc.name+" #2", sentCh, done)

			if err := waitDoneOrTimeout(t, "v6SendAndRead result", done); err != nil {
				t.Fatalf("v6SendAndRead(%s) failed: %v", tc.name, err)
			}
			if m0.TransactionID != m1.TransactionID || m0.TransactionID != m2.TransactionID {
				t.Fatalf("%s TransactionID drifted: %s, %s, %s", tc.name, m0.TransactionID, m1.TransactionID, m2.TransactionID)
			}
			for i, m := range []*dhcpv6.Message{m0, m1, m2} {
				if got := m.Options.ElapsedTime(); got != tc.wantElapsed[i] {
					t.Fatalf("%s attempt #%d ElapsedTime = %v, want %v", tc.name, i, got, tc.wantElapsed[i])
				}
				if n := len(m.GetOption(dhcpv6.OptionElapsedTime)); n != 1 {
					t.Fatalf("%s attempt #%d OptionElapsedTime count = %d, want 1", tc.name, i, n)
				}
			}
		})
	}
}

func TestV6AcquireAndSendAndReadCancelPromptly19383(t *testing.T) {
	hw := net.HardwareAddr{0x02, 0, 0, 0, 0, 0x66}
	clientDUID := acceptanceV6DUID(0x66)
	mods := []dhcpv6.Modifier{dhcpv6.WithClientID(clientDUID)}

	t.Run("already canceled context sends zero packets", func(t *testing.T) {
		conn := newRetransmitTestConn(nil)
		client := newTestNClient6(t, conn, hw)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		if _, err := v6AcquireWithPolicy(ctx, client, mods, v6SolicitRetransmitPolicy(), v6RequestRetransmitPolicy()); !errors.Is(err, context.Canceled) {
			t.Fatalf("v6AcquireWithPolicy err = %v, want context.Canceled", err)
		}
		if len(conn.sentMessages()) != 0 {
			t.Fatalf("sent %d packets on already-canceled ctx, want 0", len(conn.sentMessages()))
		}
	})

	t.Run("cancel mid-RT1 returns promptly without stalling", func(t *testing.T) {
		clk := newTestVirtualTimerClock()
		sentCh := make(chan struct{}, 4)
		conn := newRetransmitTestConn(func(_ int, _ *dhcpv6.Message) {
			sentCh <- struct{}{}
		})
		client := newTestNClient6(t, conn, hw)

		solPolicy := v6SolicitRetransmitPolicy()
		solPolicy.now = clk.now
		solPolicy.after = clk.after
		solPolicy.randUnit = func() float64 { return 0 }

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() {
			_, err := v6AcquireWithPolicy(ctx, client, mods, solPolicy, v6RequestRetransmitPolicy())
			done <- err
		}()

		waitSignalOrDone(t, "SOLICIT #0 send", sentCh, done)
		clk.waitArmedAndFire(t, 0)
		waitSignalOrDone(t, "SOLICIT #1 send", sentCh, done)
		clk.waitArmed(t, 1)
		cancel()

		if err := waitDoneOrTimeout(t, "canceled v6AcquireWithPolicy", done); !errors.Is(err, context.Canceled) {
			t.Fatalf("v6AcquireWithPolicy err = %v, want context.Canceled", err)
		}
	})

	t.Run("production context.WithTimeout step path retries with same XID and elapsed time", func(t *testing.T) {
		var conn *retransmitTestConn
		conn = newRetransmitTestConn(func(attempt int, msg *dhcpv6.Message) {
			if msg.MessageType == dhcpv6.MessageTypeSolicit && attempt >= 2 {
				reply := testV6ReplyFor(msg, acceptanceV6DUID(0x77), "2606:4700::77")
				dhcpv6.WithRapidCommit(reply)
				conn.inject(reply)
			}
		})
		client := newTestNClient6(t, conn, hw)

		solPolicy := v6RetransmitPolicy{
			irt:      100 * time.Millisecond,
			mrt:      time.Second,
			randUnit: func() float64 { return 0 },
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		reply, err := v6AcquireWithPolicy(ctx, client, mods, solPolicy, v6RequestRetransmitPolicy())
		if err != nil {
			t.Fatalf("real-timer retry failed: %v", err)
		}
		if !sameDUID(reply.Options.ServerID(), acceptanceV6DUID(0x77)) {
			t.Fatalf("unexpected server DUID %v", reply.Options.ServerID())
		}
		sent := conn.sentMessages()
		if len(sent) < 2 {
			t.Fatalf("sent count = %d, want >= 2", len(sent))
		}
		for i := 1; i < len(sent); i++ {
			if sent[i].TransactionID != sent[0].TransactionID {
				t.Fatalf("XID changed across real-timer retry #%d: %s vs %s",
					i, sent[0].TransactionID, sent[i].TransactionID)
			}
		}
		if sent[0].Options.ElapsedTime() != 0 || sent[1].Options.ElapsedTime() == 0 {
			t.Fatalf("ElapsedTime progression = %v -> %v, want 0 -> >0",
				sent[0].Options.ElapsedTime(), sent[1].Options.ElapsedTime())
		}
	})
}

// TestV6AcquireProductionEntryAcceptsDelayedAdvertise19383 exercises the
// production v6Acquire entry point directly (no injected test policy) so a
// revert to the pre-#19383 single-1s-SOLICIT implementation fails RED with
// ErrNoResponse after sending only one SOLICIT.
func TestV6AcquireProductionEntryAcceptsDelayedAdvertise19383(t *testing.T) {
	hw := net.HardwareAddr{0x02, 0, 0, 0, 0, 0x88}
	clientDUID := acceptanceV6DUID(0x88)
	mods := []dhcpv6.Modifier{dhcpv6.WithClientID(clientDUID)}
	var firstSolicit *dhcpv6.Message

	var conn *retransmitTestConn
	conn = newRetransmitTestConn(func(_ int, msg *dhcpv6.Message) {
		switch msg.MessageType {
		case dhcpv6.MessageTypeSolicit:
			if firstSolicit == nil {
				firstSolicit = msg
				return // silent during first RT (~1s)
			}
			// Reply on the retransmitted SOLICIT using the FIRST SOLICIT's XID.
			conn.inject(acceptanceAdvertise(firstSolicit, acceptanceV6DUID(0x99), 50, "2606:4700::99"))
		case dhcpv6.MessageTypeRequest:
			conn.inject(testV6ReplyFor(msg, msg.Options.ServerID(), "2606:4700::99"))
		}
	})
	client, err := nclient6.NewWithConn(conn, hw, nclient6.WithRetry(1), nclient6.WithTimeout(time.Minute))
	if err != nil {
		t.Fatalf("create nclient6: %v", err)
	}
	defer client.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	reply, err := v6Acquire(ctx, client, mods)
	if err != nil {
		t.Fatalf("v6Acquire failed on delayed ADVERTISE after first RT: %v", err)
	}
	if !sameDUID(reply.Options.ServerID(), acceptanceV6DUID(0x99)) {
		t.Fatalf("Reply server = %v, want delayed server %v", reply.Options.ServerID(), acceptanceV6DUID(0x99))
	}
	sent := conn.sentMessages()
	if len(sent) < 3 ||
		sent[0].MessageType != dhcpv6.MessageTypeSolicit ||
		sent[1].MessageType != dhcpv6.MessageTypeSolicit ||
		sent[len(sent)-1].MessageType != dhcpv6.MessageTypeRequest {
		t.Fatalf("sent messages = %v, want [SOLICIT, SOLICIT..., REQUEST]", sent)
	}
	for i := 1; i < len(sent)-1; i++ {
		if sent[i].MessageType != dhcpv6.MessageTypeSolicit {
			t.Fatalf("sent[%d] = %s, want SOLICIT", i, sent[i].MessageType)
		}
		if sent[i].TransactionID != sent[0].TransactionID {
			t.Fatalf("SOLICIT #%d TransactionID changed on retransmit: %s vs %s",
				i, sent[0].TransactionID, sent[i].TransactionID)
		}
	}
	if sent[len(sent)-1].TransactionID == sent[0].TransactionID {
		t.Fatalf("REQUEST reused SOLICIT TransactionID %s", sent[0].TransactionID)
	}
	if sent[0].Options.ElapsedTime() != 0 {
		t.Fatalf("SOLICIT #0 ElapsedTime = %v, want 0", sent[0].Options.ElapsedTime())
	}
	if sent[1].Options.ElapsedTime() < time.Second {
		t.Fatalf("SOLICIT #1 ElapsedTime = %v, want >= 1s", sent[1].Options.ElapsedTime())
	}
}
