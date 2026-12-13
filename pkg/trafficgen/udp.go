package trafficgen

import (
	"errors"
	"net"
	"syscall"
	"time"
)

// UDPBackend transports Ethernet frames over standard UDP sockets (e.g.
// 127.0.0.1 loopback) so cross-process generator/sink tests run without root.
type UDPBackend struct {
	conn      *net.UDPConn
	peer      *net.UDPAddr
	rxTimeout time.Duration
	rxBuf     []byte
}

// OpenUDPReceiver binds a UDP socket for Sink reception (use "127.0.0.1:0" for
// an ephemeral port).
func OpenUDPReceiver(listenAddr string, rxTimeout time.Duration) (*UDPBackend, error) {
	addr, err := net.ResolveUDPAddr("udp", listenAddr)
	if err != nil {
		return nil, err
	}
	conn, err := net.ListenUDP("udp", addr)
	if err != nil {
		return nil, err
	}
	_ = conn.SetReadBuffer(4 << 20)
	if rxTimeout <= 0 {
		rxTimeout = 10 * time.Millisecond
	}
	return &UDPBackend{
		conn:      conn,
		rxTimeout: rxTimeout,
		rxBuf:     make([]byte, 65536),
	}, nil
}

// OpenUDPSender opens a UDP socket sending frames to targetAddr.
func OpenUDPSender(targetAddr string) (*UDPBackend, error) {
	peer, err := net.ResolveUDPAddr("udp", targetAddr)
	if err != nil {
		return nil, err
	}
	conn, err := net.DialUDP("udp", nil, peer)
	if err != nil {
		return nil, err
	}
	_ = conn.SetWriteBuffer(4 << 20)
	return &UDPBackend{conn: conn, peer: peer}, nil
}

func (u *UDPBackend) LocalAddr() string {
	return u.conn.LocalAddr().String()
}

func isTransientUDPWriteErr(err error) bool {
	return errors.Is(err, syscall.EAGAIN) ||
		errors.Is(err, syscall.EWOULDBLOCK) ||
		errors.Is(err, syscall.ENOBUFS)
}

func (u *UDPBackend) SendBatch(frames [][]byte) (int, error) {
	sent := 0
	for _, f := range frames {
		if _, err := u.conn.Write(f); err != nil {
			if isTransientUDPWriteErr(err) {
				return sent, nil
			}
			// Permanent or unrecoverable send error (closed socket,
			// ECONNREFUSED, EMSGSIZE, etc.) — do not spin forever.
			return sent, err
		}
		sent++
	}
	return sent, nil
}

func (u *UDPBackend) Recv(fn func(frame []byte, rxNanos int64)) int {
	_ = u.conn.SetReadDeadline(time.Now().Add(u.rxTimeout))
	got := 0
	for got < 64 {
		n, _, err := u.conn.ReadFromUDP(u.rxBuf)
		if err != nil {
			break
		}
		fn(u.rxBuf[:n], time.Now().UnixNano())
		got++
		_ = u.conn.SetReadDeadline(time.Now().Add(time.Microsecond))
	}
	return got
}

func (u *UDPBackend) Close() error { return u.conn.Close() }
