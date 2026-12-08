package logging

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"syscall"
	"time"
)

const (
	// defaultUDPSourceCheckInterval bounds how often a connected UDP socket
	// verifies that its pinned LocalAddr is still assigned on the host
	// (#19375). On Linux IPv6 (and some routing states), writing to a connected
	// UDP socket whose implicit source was renumbered away can keep returning
	// nil while transmitting from the removed address (sibling of flow-export
	// #15073). A 30s cadence keeps the steady-state write hot path (and dead
	// IP-literal ECONNREFUSED storms) free of per-packet netlink dumps while
	// still self-healing silent renumbering.
	defaultUDPSourceCheckInterval = 30 * time.Second

	// defaultUDPMaxRedialBackoff caps exponential backoff when UDP re-dialing
	// fails repeatedly (e.g., egress interface down or source IP absent),
	// preventing tight-loop dial storms.
	defaultUDPMaxRedialBackoff = 30 * time.Second
)

// errUDPSourceStale signals that the connected UDP socket's pinned source IP
// was confirmed removed and re-dial is currently in backoff (#19375). Sends
// fail fast instead of transmitting datagrams from a deleted address.
var errUDPSourceStale = errors.New("syslog udp source address no longer assigned")

var (
	// udpSourceCheckInterval and udpMaxRedialBackoff are vars so tests can
	// shrink them without wall-clock sleeps; production never writes them.
	udpSourceCheckInterval = defaultUDPSourceCheckInterval
	udpMaxRedialBackoff    = defaultUDPMaxRedialBackoff

	// syslogLocalAddrsFn enumerates the host's currently assigned addresses for
	// stale-source detection (#19375). Nil in production selects
	// net.InterfaceAddrs; tests may substitute a deterministic view.
	syslogLocalAddrsFn func() ([]net.Addr, error)
)

// swapConn atomically replaces s.conn with newConn unless Close won the race,
// returning the previous connection for the caller to close outside connMu.
func (s *SyslogClient) swapConn(newConn net.Conn) (net.Conn, bool) {
	s.connMu.Lock()
	defer s.connMu.Unlock()
	if s.closed.Load() {
		return nil, false
	}
	old := s.conn
	s.conn = newConn
	return old, true
}

// canRedialUDP reports whether this UDP client has a dial target (or test dial
// seam). Clients built via NewSyslogClientWithConn(fake, "udp") with no
// remoteAddr and no dialFn cannot be re-dialed.
func (s *SyslogClient) canRedialUDP() bool {
	return s.dialFn != nil || s.remoteAddr != ""
}

// udpBaseRedialBackoff returns the initial backoff interval for UDP re-dial
// failures. It honors reconnectCooldown when set and falls back to
// defaultReconnectCooldown so struct-literal clients cannot spin without a
// backoff floor.
func (s *SyslogClient) udpBaseRedialBackoff() time.Duration {
	if s.reconnectCooldown > 0 {
		return s.reconnectCooldown
	}
	return defaultReconnectCooldown
}

// udpRedialBackoffActive reports whether UDP re-dialing is currently suppressed
// by backoff. Called with s.mu held.
func (s *SyslogClient) udpRedialBackoffActive(now time.Time) bool {
	return !s.udpNextRedial.IsZero() && now.Before(s.udpNextRedial)
}

// armUDPRedialBackoff advances capped exponential backoff after a failed UDP
// re-dial or a failed post-redial retry write. Called with s.mu held.
func (s *SyslogClient) armUDPRedialBackoff(now time.Time) {
	base := s.udpBaseRedialBackoff()
	maxBackoff := udpMaxRedialBackoff
	if maxBackoff < base {
		maxBackoff = base
	}
	next := s.udpRedialBackoff * 2
	if next < base {
		next = base
	}
	if next > maxBackoff {
		next = maxBackoff
	}
	s.udpRedialBackoff = next
	s.udpNextRedial = now.Add(next)
}

// clearUDPRedialBackoff resets UDP re-dial backoff after a successful write or
// full recovery. Called with s.mu held.
func (s *SyslogClient) clearUDPRedialBackoff() {
	s.udpRedialBackoff = 0
	s.udpNextRedial = time.Time{}
}

// isUDPRedialError reports whether err is a kernel network/route/source-address
// error on a connected UDP socket that re-dialing can recover from (#19375).
//
// ECONNREFUSED is deliberately excluded here: on a connected UDP socket to an
// IP-literal collector, ICMP port-unreachable means the collector daemon is
// down while the local source and route are valid (#9165). Hostname collectors
// still re-dial on write error via udpRemoteIsHostname so DNS moves recover.
func isUDPRedialError(err error) bool {
	switch {
	case errors.Is(err, syscall.EINVAL),
		errors.Is(err, syscall.EADDRNOTAVAIL),
		errors.Is(err, syscall.ENETUNREACH),
		errors.Is(err, syscall.EHOSTUNREACH),
		errors.Is(err, syscall.ENETDOWN),
		errors.Is(err, syscall.EHOSTDOWN),
		errors.Is(err, syscall.ENONET),
		errors.Is(err, syscall.EPERM),
		errors.Is(err, syscall.EACCES):
		return true
	default:
		return false
	}
}

// udpRemoteIsHostname reports whether s.remoteAddr targets a DNS name rather
// than an IP literal.
func (s *SyslogClient) udpRemoteIsHostname() bool {
	if s.remoteAddr == "" {
		return false
	}
	host, _, err := net.SplitHostPort(s.remoteAddr)
	if err != nil || host == "" {
		return false
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return false
	}
	return true
}

// syslogLocalAddrOf reads conn.LocalAddr(), recovering panics from test doubles
// that embed a nil net.Conn (e.g. errConn9165).
func syslogLocalAddrOf(conn net.Conn) (addr net.Addr) {
	if conn == nil {
		return nil
	}
	defer func() {
		if recover() != nil {
			addr = nil
		}
	}()
	return conn.LocalAddr()
}

// syslogIPFromNetIP converts net.IP to an unmapped netip.Addr.
func syslogIPFromNetIP(ip net.IP) (netip.Addr, bool) {
	if ip4 := ip.To4(); ip4 != nil {
		return netip.AddrFrom4([4]byte(ip4)), true
	}
	if ip16 := ip.To16(); ip16 != nil {
		return netip.AddrFrom16([16]byte(ip16)), true
	}
	return netip.Addr{}, false
}

// syslogAddrIsAssigned reports whether ip is still assigned on the host by
// exact IP equality (ignoring interface prefix masks so a same-subnet renumber
// such as 192.0.2.1/24 -> 192.0.2.2/24 is detected, mirroring #16757).
// Enumeration errors or unparseable/unspecified inputs return true so healthy
// sockets and synthetic test fakes never churn.
func syslogAddrIsAssigned(ip string) bool {
	needle, err := netip.ParseAddr(ip)
	if err != nil {
		return true
	}
	needle = needle.WithZone("").Unmap()
	if needle.IsUnspecified() {
		return true
	}
	fn := syslogLocalAddrsFn
	if fn == nil {
		fn = net.InterfaceAddrs
	}
	addrs, err := fn()
	if err != nil || len(addrs) == 0 {
		return true
	}
	for _, a := range addrs {
		switch v := a.(type) {
		case *net.IPNet:
			if v.IP != nil {
				if addr, ok := syslogIPFromNetIP(v.IP); ok && addr == needle {
					return true
				}
			}
		case *net.IPAddr:
			if v.IP != nil {
				if addr, ok := syslogIPFromNetIP(v.IP); ok && addr == needle {
					return true
				}
			}
		}
	}
	return false
}

// udpConnSourceStale reports whether conn's pinned local source IP is no longer
// assigned on the host.
func (s *SyslogClient) udpConnSourceStale(conn net.Conn) bool {
	la := syslogLocalAddrOf(conn)
	if la == nil {
		return false
	}
	host, _, err := net.SplitHostPort(la.String())
	if err != nil || host == "" {
		return false
	}
	return !syslogAddrIsAssigned(host)
}

// shouldRedialUDPOnWriteError decides whether a failed UDP datagram write
// warrants re-dialing the connected UDP socket (#19375). Zero-syscall
// predicates run first; the local-address check for non-redial errors (such as
// ECONNREFUSED on an IP literal) is throttled to at most once per
// udpSourceCheckInterval so a dead collector never drives per-packet netlink
// dumps. Called with s.mu held.
func (s *SyslogClient) shouldRedialUDPOnWriteError(conn net.Conn, err error, now time.Time) bool {
	if conn == nil || !s.canRedialUDP() {
		return false
	}
	if isUDPRedialError(err) || s.udpRemoteIsHostname() {
		return true
	}
	if udpSourceCheckInterval <= 0 {
		return false
	}
	if !s.udpLastSourceCheck.IsZero() && now.Sub(s.udpLastSourceCheck) < udpSourceCheckInterval {
		return false
	}
	if s.udpConnSourceStale(conn) {
		return true
	}
	s.udpLastSourceCheck = now
	return false
}

// redialUDP opens a fresh UDP socket via s.dialConn, atomically swaps it into
// s.conn, and closes the displaced socket. On dial failure the previous socket
// stays attached (so Close still tears it down and transient blips can still
// recover in place). If Close races the dial, the new socket is closed and
// errSyslogClientClosed is returned (#4806). Called with s.mu held.
func (s *SyslogClient) redialUDP() error {
	if s.closed.Load() {
		return errSyslogClientClosed
	}
	conn, err := s.dialConn()
	if err != nil {
		if s.closed.Load() {
			return errSyslogClientClosed
		}
		return err
	}
	old, ok := s.swapConn(conn)
	if !ok {
		_ = closeSyslogConn(conn)
		return errSyslogClientClosed
	}
	if old != nil && old != conn {
		_ = closeSyslogConn(old)
	}
	return nil
}

// redialStaleUDPSource attempts one re-dial after the stale-source canary
// confirmed the socket's LocalAddr is no longer assigned. On failure it latches
// udpSourceStale and arms backoff so subsequent sends fail fast instead of
// transmitting from the removed IP. Called with s.mu held.
func (s *SyslogClient) redialStaleUDPSource() (bool, *pendingDebug, *pendingDropWarn, error) {
	dbg := &pendingDebug{msg: "syslog udp source address stale, re-dialing"}
	if rerr := s.redialUDP(); rerr != nil {
		if rerr == errSyslogClientClosed {
			return false, dbg, s.noteDrop(dropWrite, rerr), errSyslogClientClosed
		}
		dbg.err = rerr
		s.udpSourceStale = true
		s.armUDPRedialBackoff(s.now())
		return false, dbg, s.noteDrop(dropDial, rerr), fmt.Errorf("syslog udp redial %s: %w", s.remoteAddr, rerr)
	}
	s.udpSourceStale = false
	s.clearUDPRedialBackoff()
	s.udpLastSourceCheck = s.now()
	return true, dbg, nil, nil
}

// maybeRefreshStaleUDPSource runs the low-frequency stale-source canary before
// a UDP write (#19375). On healthy sockets within udpSourceCheckInterval it
// performs zero syscalls and zero socket churn. When the pinned local IP has
// been removed without causing a write error (e.g. Linux IPv6 renumbering), it
// re-dials once (backoff-gated) and returns redialed=true so the caller does
// not dial a second time if the immediate write also fails. A failed
// stale-source re-dial latches udpSourceStale and fails fast during backoff
// instead of transmitting from the removed address. Called with s.mu held.
func (s *SyslogClient) maybeRefreshStaleUDPSource() (bool, *pendingDebug, *pendingDropWarn, error) {
	if s.protocol != "udp" || !s.canRedialUDP() {
		return false, nil, nil, nil
	}
	now := s.now()
	if s.udpLastSourceCheck.IsZero() {
		s.udpLastSourceCheck = now
		return false, nil, nil, nil
	}
	if s.udpSourceStale {
		if s.udpRedialBackoffActive(now) {
			return false, nil, s.noteDrop(dropCooldown, errUDPSourceStale), errUDPSourceStale
		}
		conn := s.loadConn()
		if conn == nil || !s.udpConnSourceStale(conn) {
			s.udpSourceStale = false
			s.clearUDPRedialBackoff()
			s.udpLastSourceCheck = now
			return false, nil, nil, nil
		}
		return s.redialStaleUDPSource()
	}
	if udpSourceCheckInterval <= 0 || now.Sub(s.udpLastSourceCheck) < udpSourceCheckInterval {
		return false, nil, nil, nil
	}
	if s.udpRedialBackoffActive(now) {
		return false, nil, nil, nil
	}
	conn := s.loadConn()
	if conn == nil || !s.udpConnSourceStale(conn) {
		s.udpLastSourceCheck = now
		return false, nil, nil, nil
	}
	return s.redialStaleUDPSource()
}

// noteUDPWriteSuccess clears UDP re-dial backoff after a healthy datagram write
// once the socket is not parked stale. Called with s.mu held.
func (s *SyslogClient) noteUDPWriteSuccess() {
	if s.protocol != "udp" || s.udpSourceStale || s.udpNextRedial.IsZero() {
		return
	}
	s.clearUDPRedialBackoff()
}

// handleUDPWriteError handles a failed UDP write in SendAt and SendBinary
// (#19375). Backoff is checked first (zero syscalls while backed off). If the
// pre-write canary already re-dialed in this Send call (alreadyRedialed), it
// arms backoff and drops without a second dial. Otherwise, source/route errors,
// throttled stale-source detections, or hostname collectors re-dial once and
// retry the datagram; dead IP-literal collectors (ECONNREFUSED, #9165) and
// write-deadline timeouts (#9025) count as write drops with zero churn.
// Called with s.mu held; emits no slog directly (#2287/#8597).
func (s *SyslogClient) handleUDPWriteError(
	err error,
	retryWrite func() error,
	alreadyRedialed bool,
) (*pendingDebug, *pendingDropWarn, error) {
	if isTimeout(err) {
		return nil, s.noteDrop(dropWrite, err), err
	}
	now := s.now()
	if alreadyRedialed {
		s.armUDPRedialBackoff(now)
		return nil, s.noteDrop(dropWrite, err), err
	}
	if s.udpRedialBackoffActive(now) {
		return nil, s.noteDrop(dropWrite, err), err
	}
	conn := s.loadConn()
	if !s.shouldRedialUDPOnWriteError(conn, err, now) {
		return nil, s.noteDrop(dropWrite, err), err
	}
	pendingDbg := &pendingDebug{msg: "syslog udp send failed, re-dialing", err: err}
	if rerr := s.redialUDP(); rerr != nil {
		if rerr == errSyslogClientClosed {
			return pendingDbg, s.noteDrop(dropWrite, err), rerr
		}
		s.armUDPRedialBackoff(s.now())
		return pendingDbg, s.noteDrop(dropDial, rerr), fmt.Errorf("syslog udp redial %s: %w", s.remoteAddr, rerr)
	}
	if s.closed.Load() {
		return pendingDbg, s.noteDrop(dropWrite, err), errSyslogClientClosed
	}
	if werr := retryWrite(); werr != nil {
		if s.closed.Load() {
			return pendingDbg, s.noteDrop(dropWrite, werr), errSyslogClientClosed
		}
		s.armUDPRedialBackoff(s.now())
		return pendingDbg, s.noteDrop(dropWrite, werr), werr
	}
	s.udpSourceStale = false
	s.clearUDPRedialBackoff()
	s.udpLastSourceCheck = s.now()
	return pendingDbg, nil, nil
}
