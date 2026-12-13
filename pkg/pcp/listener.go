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

// Listener serves PCP requests over one or more UDP sockets (default UDP/5351)
// and drives the Server's min-heap expiry loop.
type Listener struct {
	server   *Server
	nowFn    func() time.Time
	conns    []*net.UDPConn
	bindings []ListenBinding

	mu     sync.Mutex
	closed bool
	cancel context.CancelFunc
	wg     sync.WaitGroup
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
		bindings: append([]ListenBinding(nil), bindings...),
	}
	for _, b := range bindings {
		conn, err := listenUDP(b)
		if err != nil {
			_ = l.closeConns()
			return nil, fmt.Errorf("pcp listen %s (%s dev=%q): %w", b.Address, b.Network, b.Device, err)
		}
		l.conns = append(l.conns, conn)
	}
	return l, nil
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
	lc := net.ListenConfig{}
	if b.Device != "" {
		dev := b.Device
		lc.Control = func(_, _ string, c syscall.RawConn) error {
			var sockErr error
			if err := c.Control(func(fd uintptr) {
				sockErr = syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, dev)
			}); err != nil {
				return err
			}
			return sockErr
		}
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
	out := make([]netip.AddrPort, 0, len(l.conns))
	for _, c := range l.conns {
		if ua, ok := c.LocalAddr().(*net.UDPAddr); ok {
			out = append(out, ua.AddrPort())
		}
	}
	return out
}

// Start launches the UDP read loops and the 1-second min-heap expiry ticker.
func (l *Listener) Start(ctx context.Context) {
	l.mu.Lock()
	if l.closed || l.cancel != nil {
		l.mu.Unlock()
		return
	}
	runCtx, cancel := context.WithCancel(ctx)
	l.cancel = cancel
	for i, conn := range l.conns {
		ifID := l.bindings[i].IfID
		l.wg.Add(1)
		go l.serveConn(runCtx, conn, ifID)
	}
	l.wg.Add(1)
	go l.expireLoop(runCtx)
	l.mu.Unlock()
}

func (l *Listener) serveConn(ctx context.Context, conn *net.UDPConn, ifID uint16) {
	defer l.wg.Done()
	// Buffer > MaxMessage so oversized packets are detected as MALFORMED_REQUEST.
	buf := make([]byte, MaxMessage+64)
	for {
		n, src, err := conn.ReadFromUDPAddrPort(buf)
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
			_, _ = conn.WriteToUDPAddrPort(resp, src)
		}
	}
}

func (l *Listener) expireLoop(ctx context.Context) {
	defer l.wg.Done()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			l.server.Expire(now)
		}
	}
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
	l.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	err := l.closeConns()
	l.wg.Wait()
	return err
}

func (l *Listener) closeConns() error {
	var firstErr error
	for _, c := range l.conns {
		if c == nil {
			continue
		}
		if err := c.Close(); err != nil && !errors.Is(err, net.ErrClosed) && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}
