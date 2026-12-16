package pcp

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"syscall"
	"time"
)

// ListenBinding describes one UDP socket bound by a Listener.
type ListenBinding struct {
	Network string // "udp", "udp4", or "udp6"
	Address string // e.g. ":5351", "127.0.0.1:0", "[::1]:0"
	Device  string // optional interface or VRF netdevice for SO_BINDTODEVICE
	IfID    uint16 // logical inside interface ID handed to Server.Handle
}

type listenBindingKey struct {
	network string
	address string
	device  string
	ifID    uint16
}

func makeListenBindingKey(b ListenBinding) listenBindingKey {
	netw := b.Network
	if netw == "" {
		netw = "udp"
	}
	return listenBindingKey{
		network: netw,
		address: b.Address,
		device:  b.Device,
		ifID:    b.IfID,
	}
}

type activeListenBinding struct {
	binding ListenBinding
	conn    *net.UDPConn
	cancel  context.CancelFunc
	done    chan struct{}
}

// Listener serves PCP requests over one or more UDP sockets (default UDP/5351).
// Lease expiry is owned by Server.StartExpiry so expiry continues across
// zero-binding intervals and listener rebuilds (#19736).
// Keyed reconciliation via NewReconcilingListener + Reconcile retains
// unaffected healthy sockets when adding or modifying another binding (#19871).
type Listener struct {
	server   *Server
	nowFn    func() time.Time
	listenFn func(ListenBinding) (*net.UDPConn, error)

	mu                  sync.Mutex
	closed              bool
	started             bool
	runCtx              context.Context
	cancel              context.CancelFunc
	active              map[listenBindingKey]*activeListenBinding
	order               []listenBindingKey
	wg                  sync.WaitGroup
	announceSendFn      func(ListenBinding, *net.UDPConn, *net.UDPAddr, []byte) error
	lastAnnounce        time.Time
	announceMinInterval time.Duration
}

// NewListener binds UDP sockets for the provided bindings and prepares the
// listener to serve. Failing closed when bindings is empty prevents
// accidental wildcard binds on WAN interfaces.
func NewListener(srv *Server, bindings []ListenBinding) (*Listener, error) {
	if srv == nil {
		return nil, errors.New("pcp: nil server")
	}
	if len(bindings) == 0 {
		return nil, errors.New("pcp: no listen bindings configured")
	}
	l := &Listener{
		server:   srv,
		nowFn:    time.Now,
		listenFn: listenUDP,
		active:   make(map[listenBindingKey]*activeListenBinding, len(bindings)),
	}
	for _, b := range bindings {
		k := makeListenBindingKey(b)
		if _, dup := l.active[k]; dup {
			continue
		}
		conn, err := l.openUDP(b)
		if err != nil {
			_ = l.closeAllConnsLocked()
			return nil, fmt.Errorf("pcp listen %s (%s dev=%q): %w", b.Address, b.Network, b.Device, err)
		}
		l.active[k] = &activeListenBinding{binding: b, conn: conn}
		l.order = append(l.order, k)
	}
	return l, nil
}

// NewReconcilingListener constructs a keyed Listener whose socket set is
// managed incrementally via Reconcile (#19871). Passing nil listenFn uses the
// default SO_BINDTODEVICE UDP socket binder.
func NewReconcilingListener(srv *Server, listenFn func(ListenBinding) (*net.UDPConn, error)) (*Listener, error) {
	if srv == nil {
		return nil, errors.New("pcp: nil server")
	}
	if listenFn == nil {
		listenFn = listenUDP
	}
	return &Listener{
		server:   srv,
		nowFn:    time.Now,
		listenFn: listenFn,
		active:   make(map[listenBindingKey]*activeListenBinding),
	}, nil
}

func (l *Listener) openUDP(b ListenBinding) (*net.UDPConn, error) {
	if l.listenFn != nil {
		return l.listenFn(b)
	}
	return listenUDP(b)
}

// Reconcile updates the keyed set of bound UDP sockets to match desired (#19871):
//   - Bindings absent from desired are always closed (even when another binding fails).
//   - Bindings already active and still desired are retained undisturbed.
//   - Newly desired bindings are opened individually; a bind failure returns that
//     binding in failed alongside the first error without tearing down healthy sockets.
func (l *Listener) Reconcile(desired []ListenBinding) (failed []ListenBinding, firstErr error) {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return append([]ListenBinding(nil), desired...), errors.New("pcp: listener closed")
	}
	want := make(map[listenBindingKey]ListenBinding, len(desired))
	wantOrder := make([]listenBindingKey, 0, len(desired))
	for _, b := range desired {
		k := makeListenBindingKey(b)
		if _, dup := want[k]; dup {
			continue
		}
		want[k] = b
		wantOrder = append(wantOrder, k)
	}

	var toClose []*activeListenBinding
	for k, ab := range l.active {
		if _, keep := want[k]; !keep {
			toClose = append(toClose, ab)
			delete(l.active, k)
		}
	}
	// Cancel and close removed sockets BEFORE opening newly desired sockets so
	// replacing a binding on the same (address, device) with a new IfID or
	// Network never self-conflicts with EADDRINUSE (#19871).
	for _, ab := range toClose {
		if ab.cancel != nil {
			ab.cancel()
		}
		if ab.conn != nil {
			_ = ab.conn.Close()
		}
	}

	for _, k := range wantOrder {
		if _, exists := l.active[k]; exists {
			continue
		}
		b := want[k]
		conn, err := l.openUDP(b)
		if err != nil {
			failed = append(failed, b)
			if firstErr == nil {
				firstErr = fmt.Errorf("pcp listen %s (%s dev=%q): %w", b.Address, b.Network, b.Device, err)
			}
			continue
		}
		ab := &activeListenBinding{binding: b, conn: conn}
		l.active[k] = ab
		if l.started && l.runCtx != nil {
			l.startBindingLocked(ab)
		}
	}

	nextOrder := make([]listenBindingKey, 0, len(l.active))
	for _, k := range wantOrder {
		if _, ok := l.active[k]; ok {
			nextOrder = append(nextOrder, k)
		}
	}
	l.order = nextOrder
	l.mu.Unlock()

	for _, ab := range toClose {
		if ab.done != nil {
			<-ab.done
		}
	}
	return failed, firstErr
}

// ActiveBindings returns a snapshot of the currently bound ListenBindings.
func (l *Listener) ActiveBindings() []ListenBinding {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]ListenBinding, 0, len(l.order))
	for _, k := range l.order {
		if ab, ok := l.active[k]; ok {
			out = append(out, ab.binding)
		}
	}
	return out
}

// BuildBindings constructs ListenBindings from Config (listen interfaces,
// listen VRFs, and listen port). When neither listen-interface nor listen-vrf
// is configured, it returns nil (fail-closed) rather than synthesizing a
// wildcard binding on all interfaces. Unresolved devices (ifIndexFn returning
// 0) are omitted so they cannot be forged as inside interface 1.
func BuildBindings(cfg Config, ifIndexFn func(name string) uint16) []ListenBinding {
	port := cfg.ListenPort
	if port == 0 {
		port = Port
	}
	addr := net.JoinHostPort("", strconv.Itoa(int(port)))
	var bindings []ListenBinding
	for _, ifName := range cfg.ListenInterfaces {
		var ifID uint16 = 1
		if ifIndexFn != nil {
			ifID = ifIndexFn(ifName)
			if ifID == 0 {
				continue
			}
		}
		bindings = append(bindings, ListenBinding{
			Network: "udp",
			Address: addr,
			Device:  ifName,
			IfID:    ifID,
		})
	}
	for _, vrfName := range cfg.ListenVRFs {
		var ifID uint16 = 1
		if ifIndexFn != nil {
			ifID = ifIndexFn(vrfName)
			if ifID == 0 {
				continue
			}
		}
		bindings = append(bindings, ListenBinding{
			Network: "udp",
			Address: addr,
			Device:  vrfName,
			IfID:    ifID,
		})
	}
	return bindings
}

func listenUDP(b ListenBinding) (*net.UDPConn, error) {
	network := b.Network
	if network == "" {
		network = "udp"
	}
	dev := b.Device
	reqNet := network
	lc := net.ListenConfig{
		Control: func(actualNet, _ string, c syscall.RawConn) error {
			var sockErr error
			if err := c.Control(func(fd uintptr) {
				if dev != "" {
					if err := syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, dev); err != nil {
						sockErr = err
						return
					}
				}
				sockErr = armPktinfoControl(fd, actualNet, reqNet)
			}); err != nil {
				return err
			}
			return sockErr
		},
	}
	pc, err := lc.ListenPacket(context.Background(), network, b.Address)
	if err != nil {
		return nil, err
	}
	uc, ok := pc.(*net.UDPConn)
	if !ok {
		_ = pc.Close()
		return nil, fmt.Errorf("expected *net.UDPConn, got %T", pc)
	}
	return uc, nil
}

// LocalAddrs returns the bound local addresses of every UDP socket.
func (l *Listener) LocalAddrs() []netip.AddrPort {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]netip.AddrPort, 0, len(l.order))
	for _, k := range l.order {
		ab, ok := l.active[k]
		if !ok || ab.conn == nil {
			continue
		}
		if ua, ok := ab.conn.LocalAddr().(*net.UDPAddr); ok {
			out = append(out, ua.AddrPort())
		}
	}
	return out
}

// Start launches the UDP read loops for all currently bound sockets and marks
// the listener active so future Reconcile additions start immediately.
func (l *Listener) Start(ctx context.Context) {
	l.mu.Lock()
	if l.closed || l.started {
		l.mu.Unlock()
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	runCtx, cancel := context.WithCancel(ctx)
	l.runCtx = runCtx
	l.cancel = cancel
	l.started = true
	for _, k := range l.order {
		if ab, ok := l.active[k]; ok {
			l.startBindingLocked(ab)
		}
	}
	l.mu.Unlock()
}

func (l *Listener) startBindingLocked(ab *activeListenBinding) {
	bCtx, bCancel := context.WithCancel(l.runCtx)
	done := make(chan struct{})
	ab.cancel = bCancel
	ab.done = done
	l.wg.Add(1)
	go l.serveConn(bCtx, ab.conn, ab.binding.IfID, done)
}

func (l *Listener) serveConn(ctx context.Context, conn *net.UDPConn, ifID uint16, done chan struct{}) {
	defer func() {
		close(done)
		l.wg.Done()
	}()
	// Buffer > MaxMessage so oversized packets are detected as MALFORMED_REQUEST.
	buf := make([]byte, MaxMessage+64)
	oob := make([]byte, 256)
	rawConn, _ := conn.SyscallConn()
	for {
		n, oobn, _, src, err := conn.ReadMsgUDPAddrPort(buf, oob)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		pkt := buf[:n]
		now := l.nowFn()
		resp := l.server.Handle(now, pkt, src, ifID)
		if len(resp) > 0 {
			ingress := parsePktinfo(oob[:oobn])
			pinEgress := !isUserspaceReinjectTUN(rawConn, ingress.ifindex)
			_ = writePCPReply(conn, resp, src, ingress, pinEgress)
		}
	}
}

// writePCPReply sends a PCP response preserving the queried local destination
// IP via IP_PKTINFO / IPV6_PKTINFO. When egress interface pinning fails (e.g.
// ENETUNREACH on asymmetric routing inside a listen-vrf), it retries once with
// pinEgress=false so the VIP source IP stays pinned without constraining the
// egress interface (#20014).
func writePCPReply(conn *net.UDPConn, resp []byte, src netip.AddrPort, ingress pktinfo, pinEgress bool) error {
	if replyOOB := ingress.replyOOB(pinEgress); len(replyOOB) > 0 {
		_, _, err := conn.WriteMsgUDPAddrPort(resp, replyOOB, src)
		if err != nil && pinEgress {
			if fallbackOOB := ingress.replyOOB(false); len(fallbackOOB) > 0 {
				_, _, err = conn.WriteMsgUDPAddrPort(resp, fallbackOOB, src)
			}
		}
		return err
	}
	_, err := conn.WriteToUDPAddrPort(resp, src)
	return err
}

// Close stops all goroutines and closes every bound UDP socket.
func (l *Listener) Close() error {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return nil
	}
	l.closed = true
	cancel := l.cancel
	err := l.closeAllConnsLocked()
	l.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	l.wg.Wait()
	return err
}

func (l *Listener) closeAllConnsLocked() error {
	var firstErr error
	for _, ab := range l.active {
		if ab == nil {
			continue
		}
		if ab.cancel != nil {
			ab.cancel()
		}
		if ab.conn == nil {
			continue
		}
		if err := ab.conn.Close(); err != nil && !errors.Is(err, net.ErrClosed) && firstErr == nil {
			firstErr = err
		}
	}
	clear(l.active)
	l.order = nil
	return firstErr
}
