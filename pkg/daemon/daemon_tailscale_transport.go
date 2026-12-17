package daemon

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/routing"
	"golang.org/x/sys/unix"
)

// daemonTailscaleUDPTransport is the daemon-owned UDP control transport used to
// transmit outbound authenticated DISCO pongs and RFC 5389 STUN Binding
// Requests from the active claimed Tailscale underlay (#19617, #19618).
type daemonTailscaleUDPTransport struct {
	mu              sync.Mutex
	active          bool
	iface           string
	routingInstance string
	port            uint16
	addr4           string
	addr6           string
	conn4           *net.UDPConn
	conn6           *net.UDPConn
	sendFn          func(to netip.AddrPort, payload []byte) error // optional test seam
	onRecv          func(from netip.AddrPort, payload []byte)
	recvWG          sync.WaitGroup
}

func newDaemonTailscaleUDPTransport() *daemonTailscaleUDPTransport {
	return &daemonTailscaleUDPTransport{}
}

// Configure updates active/standby ownership and transport bind parameters.
// Passing active=false or tc=nil closes any bound sockets so standby/stopped
// nodes never emit DISCO replies or STUN probes.
func (t *daemonTailscaleUDPTransport) Configure(tc *config.TailscaleConfig, active bool) {
	if t == nil {
		return
	}
	t.mu.Lock()
	if !active || tc == nil {
		t.active = false
		t.closeSocketsLocked()
		t.mu.Unlock()
		return
	}
	port := uint16(tc.ListenPort)
	if port == 0 {
		port = config.DefaultTailscaleListenPort
	}
	changed := !t.active || t.iface != tc.Interface || t.routingInstance != tc.RoutingInstance ||
		t.port != port || t.addr4 != tc.TransportAddress || t.addr6 != tc.TransportAddress6
	t.active = true
	t.iface = tc.Interface
	t.routingInstance = tc.RoutingInstance
	t.port = port
	t.addr4 = tc.TransportAddress
	t.addr6 = tc.TransportAddress6
	if changed {
		t.closeSocketsLocked()
	}
	t.mu.Unlock()
}

// SetRecvHandler registers an optional callback for replies arriving directly
// on the daemon-owned UDP control socket (e.g., STUN responses when not
// intercepted by AF_XDP).
func (t *daemonTailscaleUDPTransport) SetRecvHandler(fn func(from netip.AddrPort, payload []byte)) {
	if t == nil {
		return
	}
	t.mu.Lock()
	t.onRecv = fn
	t.mu.Unlock()
}

// Close tears down all UDP sockets owned by this transport.
func (t *daemonTailscaleUDPTransport) Close() {
	if t == nil {
		return
	}
	t.mu.Lock()
	t.active = false
	t.closeSocketsLocked()
	t.mu.Unlock()
	t.recvWG.Wait()
}

// Send transmits payload to the remote UDP endpoint over the active daemon
// underlay transport. Returns an explicit error when standby/inactive or if
// the underlying UDP write fails.
func (t *daemonTailscaleUDPTransport) Send(to netip.AddrPort, payload []byte) error {
	if t == nil {
		return errors.New("tailscale transport: nil transport")
	}
	if !to.IsValid() || to.Port() == 0 {
		return fmt.Errorf("tailscale transport: invalid destination %v", to)
	}
	if len(payload) == 0 {
		return errors.New("tailscale transport: empty payload")
	}

	t.mu.Lock()
	if !t.active {
		t.mu.Unlock()
		return errors.New("tailscale transport: inactive or HA standby")
	}
	if t.sendFn != nil {
		fn := t.sendFn
		t.mu.Unlock()
		return fn(to, payload)
	}
	conn, err := t.ensureSocketLocked(to.Addr().Is6())
	t.mu.Unlock()
	if err != nil {
		return fmt.Errorf("tailscale transport bind: %w", err)
	}
	if _, err := conn.WriteToUDPAddrPort(payload, to); err != nil {
		return fmt.Errorf("tailscale transport send to %s: %w", to, err)
	}
	return nil
}

func (t *daemonTailscaleUDPTransport) ensureSocketLocked(isV6 bool) (*net.UDPConn, error) {
	if isV6 {
		if t.conn6 != nil {
			return t.conn6, nil
		}
		conn, err := listenTailscaleControlUDP("udp6", t.addr6, t.routingInstance, int(t.port))
		if err != nil {
			return nil, err
		}
		t.conn6 = conn
		t.startRecvLoopLocked(conn)
		return conn, nil
	}
	if t.conn4 != nil {
		return t.conn4, nil
	}
	conn, err := listenTailscaleControlUDP("udp4", t.addr4, t.routingInstance, int(t.port))
	if err != nil {
		return nil, err
	}
	t.conn4 = conn
	t.startRecvLoopLocked(conn)
	return conn, nil
}

// tailscaleVRFDeviceName maps a non-default Tailscale routing-instance name to
// its canonical kernel VRF master device via routing.VRFDeviceName (#20702).
// Default-table aliases resolve to "" so callers stay in the main table.
func tailscaleVRFDeviceName(routingInstance string) string {
	ri := strings.TrimSpace(routingInstance)
	if ri == "" || ri == "main" || ri == "default" || ri == "inet.0" || ri == "inet6.0" {
		return ""
	}
	return routing.VRFDeviceName(ri)
}

func tailscaleControlSocketVRF(routingInstance string) string {
	return tailscaleVRFDeviceName(routingInstance)
}

func listenTailscaleControlUDP(network, bindAddr, routingInstance string, port int) (*net.UDPConn, error) {
	vrfDev := tailscaleControlSocketVRF(routingInstance)
	lc := net.ListenConfig{
		Control: func(_, _ string, c syscall.RawConn) error {
			var sockErr error
			if err := c.Control(func(fd uintptr) {
				_ = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1)
				_ = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEPORT, 1)
				if vrfDev != "" {
					// Best-effort VRF binding; ignore ENODEV/EPERM in unprivileged
					// or non-VRF lab namespaces.
					_ = unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, vrfDev)
				}
			}); err != nil {
				return err
			}
			return sockErr
		},
	}

	bindOne := func(host string, p int) (*net.UDPConn, error) {
		pc, err := lc.ListenPacket(context.Background(), network, net.JoinHostPort(host, strconv.Itoa(p)))
		if err != nil {
			return nil, err
		}
		uc, ok := pc.(*net.UDPConn)
		if !ok {
			_ = pc.Close()
			return nil, fmt.Errorf("tailscale transport: expected *net.UDPConn, got %T", pc)
		}
		return uc, nil
	}

	bindAddr = strings.TrimSpace(bindAddr)
	if bindAddr != "" {
		if c, err := bindOne(bindAddr, port); err == nil {
			return c, nil
		}
		// If the configured transport address is non-local (e.g., lab test VIP),
		// bind wildcard while preserving the configured listen_port — NEVER fall
		// back to an ephemeral :0 port that would poison STUN/peer endpoints (#19608/#19618).
		return bindOne("", port)
	}
	return bindOne("", port)
}

func (t *daemonTailscaleUDPTransport) startRecvLoopLocked(conn *net.UDPConn) {
	t.recvWG.Add(1)
	go func(c *net.UDPConn) {
		defer t.recvWG.Done()
		buf := make([]byte, 2048)
		for {
			n, from, err := c.ReadFromUDPAddrPort(buf)
			if err != nil {
				if errors.Is(err, net.ErrClosed) {
					return
				}
				t.mu.Lock()
				closed := !t.active || (c != t.conn4 && c != t.conn6)
				t.mu.Unlock()
				if closed {
					return
				}
				// Ignore transient ICMP / ECONNREFUSED errors on unconnected UDP sockets (#19617).
				continue
			}
			if n <= 0 {
				continue
			}
			t.mu.Lock()
			active := t.active
			handler := t.onRecv
			t.mu.Unlock()
			if active && handler != nil {
				pkt := append([]byte(nil), buf[:n]...)
				handler(from, pkt)
			}
		}
	}(conn)
}

func (t *daemonTailscaleUDPTransport) closeSocketsLocked() {
	if t.conn4 != nil {
		_ = t.conn4.Close()
		t.conn4 = nil
	}
	if t.conn6 != nil {
		_ = t.conn6.Close()
		t.conn6 = nil
	}
}
