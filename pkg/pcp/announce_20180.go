package pcp

import (
	"encoding/binary"
	"net"
	"time"
)

// DefaultUnsolicitedAnnounceMinInterval enforces the RFC 6887 §14.1.3 rate
// limit: a PCP server SHOULD NOT send unsolicited ANNOUNCE responses more
// frequently than once per second.
const DefaultUnsolicitedAnnounceMinInterval = time.Second

const unsolicitedAnnounceWriteDeadline = 250 * time.Millisecond

var (
	// UnsolicitedAnnounceIPv4Addr is the RFC 6887 §14.1.3 IPv4 all-hosts
	// multicast destination (224.0.0.1:5350).
	UnsolicitedAnnounceIPv4Addr = &net.UDPAddr{IP: net.IPv4(224, 0, 0, 1), Port: ClientPort}
	// UnsolicitedAnnounceIPv6Addr is the RFC 6887 §14.1.3 IPv6 all-nodes
	// link-local multicast destination ([ff02::1]:5350).
	UnsolicitedAnnounceIPv6Addr = &net.UDPAddr{IP: net.ParseIP("ff02::1"), Port: ClientPort}
)

// EncodeUnsolicitedAnnounce builds the 24-byte RFC 6887 §14.1.3 gratuitous
// ANNOUNCE response carrying the server's new Epoch Time (R=1, Op=ANNOUNCE,
// Result=SUCCESS, Lifetime=0).
func EncodeUnsolicitedAnnounce(epoch uint32) []byte {
	out := make([]byte, HeaderLen)
	out[0] = Version
	out[1] = OpAnnounce | flagResponse
	out[2] = 0
	out[3] = ResultSuccess
	// Lifetime bytes [4:8] stay 0 per RFC 6887 §14.1.3.
	binary.BigEndian.PutUint32(out[8:12], epoch)
	// Reserved bytes [12:24] stay 0.
	return out
}

// SetAnnounceSendFn overrides the multicast UDP write function used by
// AnnounceStateLoss. Passing nil restores the default WriteToUDP sender.
func (l *Listener) SetAnnounceSendFn(fn func(ListenBinding, *net.UDPConn, *net.UDPAddr, []byte) error) {
	if l == nil {
		return
	}
	l.mu.Lock()
	l.announceSendFn = fn
	l.mu.Unlock()
}

// SetAnnounceMinInterval sets the minimum cooldown between unsolicited
// ANNOUNCE emissions (defaults to DefaultUnsolicitedAnnounceMinInterval = 1s).
func (l *Listener) SetAnnounceMinInterval(d time.Duration) {
	if l == nil {
		return
	}
	l.mu.Lock()
	l.announceMinInterval = d
	l.mu.Unlock()
}

// AnnounceStateLoss emits a rate-limited RFC 6887 §14.1.3 unsolicited ANNOUNCE
// response carrying the current server Epoch to the all-nodes multicast
// destination(s) on every active bound inside interface/VRF socket (#20180).
// Returns the number of datagrams successfully written.
func (l *Listener) AnnounceStateLoss(now time.Time) int {
	if l == nil || l.server == nil {
		return 0
	}
	type target struct {
		binding ListenBinding
		conn    *net.UDPConn
	}
	l.mu.Lock()
	if l.closed || len(l.active) == 0 {
		l.mu.Unlock()
		return 0
	}
	minInterval := l.announceMinInterval
	if minInterval <= 0 {
		minInterval = DefaultUnsolicitedAnnounceMinInterval
	}
	if !l.lastAnnounce.IsZero() && now.Sub(l.lastAnnounce) < minInterval {
		l.mu.Unlock()
		return 0
	}
	l.lastAnnounce = now
	sendFn := l.announceSendFn
	targets := make([]target, 0, len(l.order))
	for _, k := range l.order {
		if ab := l.active[k]; ab != nil && ab.conn != nil {
			targets = append(targets, target{binding: ab.binding, conn: ab.conn})
		}
	}
	l.mu.Unlock()

	if len(targets) == 0 {
		return 0
	}
	pkt := EncodeUnsolicitedAnnounce(l.server.Epoch(now))
	sent := 0
	for _, t := range targets {
		dests := announceDestinationsForBinding(t.binding)
		for _, dst := range dests {
			var err error
			if sendFn != nil {
				err = sendFn(t.binding, t.conn, dst, pkt)
			} else {
				_ = t.conn.SetWriteDeadline(time.Now().Add(unsolicitedAnnounceWriteDeadline))
				_, err = t.conn.WriteToUDP(pkt, dst)
				_ = t.conn.SetWriteDeadline(time.Time{})
			}
			if err == nil {
				sent++
			}
		}
	}
	return sent
}

func announceDestinationsForBinding(b ListenBinding) []*net.UDPAddr {
	switch b.Network {
	case "udp4":
		return []*net.UDPAddr{UnsolicitedAnnounceIPv4Addr}
	case "udp6":
		return []*net.UDPAddr{UnsolicitedAnnounceIPv6Addr}
	default:
		return []*net.UDPAddr{UnsolicitedAnnounceIPv4Addr, UnsolicitedAnnounceIPv6Addr}
	}
}
