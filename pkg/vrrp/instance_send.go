package vrrp

import (
	"fmt"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

const advertTXWarnInterval = 10 * time.Second

// vrrpAdvertTXStats tracks per-family advertisement transmit errors and
// rate-limits operator warnings so persistent TX failures are surfaced without
// flooding the journal on 30 ms RETH ticks (#20341).
type vrrpAdvertTXStats struct {
	v4Errors       atomic.Uint64
	v6Errors       atomic.Uint64
	v4ConsecErrors atomic.Uint64
	v6ConsecErrors atomic.Uint64
	lastV4Warn     atomic.Int64 // Unix nanos of last IPv4 TX warning
	lastV6Warn     atomic.Int64 // Unix nanos of last IPv6 TX warning

	mu        sync.Mutex
	lastV4Err string
	lastV6Err string
}

func (vi *vrrpInstance) recordAdvertTXError(isIPv6 bool, err error) {
	var total, consec uint64
	var warnSlot *atomic.Int64
	family := "IPv4"
	if isIPv6 {
		family = "IPv6"
		total = vi.txStats.v6Errors.Add(1)
		consec = vi.txStats.v6ConsecErrors.Add(1)
		warnSlot = &vi.txStats.lastV6Warn
	} else {
		total = vi.txStats.v4Errors.Add(1)
		consec = vi.txStats.v4ConsecErrors.Add(1)
		warnSlot = &vi.txStats.lastV4Warn
	}
	errMsg := err.Error()
	vi.txStats.mu.Lock()
	if isIPv6 {
		vi.txStats.lastV6Err = errMsg
	} else {
		vi.txStats.lastV4Err = errMsg
	}
	vi.txStats.mu.Unlock()

	now := time.Now().UnixNano()
	last := warnSlot.Load()
	if last == 0 || (now-last < 0) || (now-last >= int64(advertTXWarnInterval)) {
		if warnSlot.CompareAndSwap(last, now) {
			slog.Warn("vrrp: failed to send advert",
				"key", vi.key(), "family", family, "err", err,
				"consecutive_errors", consec, "total_errors", total)
			return
		}
	}
	slog.Debug("vrrp: failed to send advert",
		"key", vi.key(), "family", family, "err", err,
		"consecutive_errors", consec, "total_errors", total)
}

func (vi *vrrpInstance) recordAdvertTXSuccess(isIPv6 bool) {
	if isIPv6 {
		if vi.txStats.v6ConsecErrors.Swap(0) != 0 {
			vi.txStats.lastV6Warn.Store(0)
			vi.txStats.mu.Lock()
			vi.txStats.lastV6Err = ""
			vi.txStats.mu.Unlock()
		}
		return
	}
	if vi.txStats.v4ConsecErrors.Swap(0) != 0 {
		vi.txStats.lastV4Warn.Store(0)
		vi.txStats.mu.Lock()
		vi.txStats.lastV4Err = ""
		vi.txStats.mu.Unlock()
	}
}

func (vi *vrrpInstance) advertTXSnapshot() (total, v4, v6 uint64, lastErr string) {
	v4 = vi.txStats.v4Errors.Load()
	v6 = vi.txStats.v6Errors.Load()
	total = v4 + v6
	vi.txStats.mu.Lock()
	switch {
	case vi.txStats.lastV4Err != "" && vi.txStats.lastV6Err != "":
		lastErr = "ipv4: " + vi.txStats.lastV4Err + "; ipv6: " + vi.txStats.lastV6Err
	case vi.txStats.lastV4Err != "":
		lastErr = vi.txStats.lastV4Err
	case vi.txStats.lastV6Err != "":
		lastErr = vi.txStats.lastV6Err
	}
	vi.txStats.mu.Unlock()
	return total, v4, v6, lastErr
}

// emitEvent sends a state change event to the manager's event channel.
func (vi *vrrpInstance) emitEvent() {
	_, effective, trackDown := vi.prioritySnapshot()
	txTotal, _, _, txErr := vi.advertTXSnapshot()
	evt := VRRPEvent{
		Interface:         vi.cfg.Interface,
		Family:            vi.cfg.Family,
		GroupID:           vi.cfg.GroupID,
		State:             vi.getState(),
		VIPs:              vi.vipsSnapshot(),
		EffectivePriority: effective,
		TrackDown:         trackDown,
		VIPDiverged:       vi.isVIPDiverged(),
		VIPUpdateFailures: vi.vipUpdateFailures.Load(),
		AdvertTXFailures:  txTotal,
		LastAdvertTXError: txErr,
	}
	select {
	case vi.eventCh <- evt:
	default:
		// Drop if channel full — warn unless we're shutting down.
		select {
		case <-vi.stopCh:
		default:
			slog.Warn("vrrp: event channel full, dropping event",
				"key", vi.key(), "state", evt.State)
			if vi.onEventDrop != nil {
				vi.onEventDrop()
			}
		}
	}
	if vi.onStateChange != nil {
		vi.onStateChange(evt.Interface, evt.GroupID, evt.Family, evt.State)
	}
}

// sendPacketDone, when non-nil, runs at the end of sendAdvert, after
// every family advert has been emitted. Test seam only (#15929):
// updateVIPs' announce send needs an interleaving point between the
// send and the caller's noteAdvertPriority, which a sendPacketFn
// callback (inside the send, before either) cannot express.
var sendPacketDone func(vi *vrrpInstance)

func (vi *vrrpInstance) sendAdvert(priority int) {
	// Serialize wire emission with VIP delta actuation (#10780). updateVIPs
	// holds vipMu until removed addresses and the configured set agree, so a
	// routine advert cannot name an address after it has left the interface.
	vi.vipMu.Lock()
	defer vi.vipMu.Unlock()
	// Snapshot once so both family adverts describe the same VIP set, version,
	// and IPv4 v3 checksum mode (#20933).
	vi.mu.RLock()
	v4Addrs, v6Addrs := splitVIPsByFamily(vi.cfg.VirtualAddresses)
	ver := effectiveVRRPVersion(vi.cfg.Version)
	noPseudo := vi.txNoPseudoHeaderLocked()
	vi.mu.RUnlock()

	// #8597 (muse-004 K20): snapshot the mu-guarded advertise interval ONCE,
	// under the lock, before either arm reads it.
	//
	// This ran on the instance run loop (a 30ms advert timer on RETH) reading
	// the config field directly while updateConfigHeld writes it under vi.mu on the
	// manager goroutine — the #5087 day-2 path, reached by any commit that
	// changes reth-advertise-interval. `go test -race` reports it at
	// instance_send.go:46 against instance.go:378.
	//
	// One snapshot for both arms, not one call per arm: a dual-stack instance
	// sends a v4 and a v6 advert from the same call, and two reads could
	// straddle a writer and put DIFFERENT MaxAdverInt values in the two
	// families' packets. The peer derives its master-down interval from that
	// field, so the two families would then disagree about the failover
	// horizon — the flapping mechanism gemini-048 finding 06 describes.
	//
	// The value is milliseconds; the /10 below converts to the centiseconds
	// RFC 5798 puts on the wire. Normalize at the send boundary with the same
	// quantum/default used by the local timer: a tolerant negative or zero
	// value must not wrap through uint16, and an inexact millisecond value must
	// not make the peer's interval disagree with this instance's timer.
	advertMS := normalizeAdvertIntervalMS9914(vi.advertiseIntervalMS())
	advertCS := advertMS / 10
	// #15929 gap 1, #15961 Opus: the wire cadence and the send-sequence
	// count are recorded ONLY AFTER at least one family write actually
	// succeeded, from THIS snapshot — a locally failed send must not
	// claim a cadence the peer never saw (which would suppress the
	// owed correction), and a commit landing inside either sendPacketFn
	// must not make the record name an interval the peer never saw.
	// The MASTER config consumer reads it (decideMasterConfigAdvert).

	// Send IPv4 advertisement if we have any IPv4 VIPs.
	sentAny := false
	if len(v4Addrs) > 0 {
		maxAdvert := uint16(advertCS) // milliseconds → centiseconds
		pkt := &VRRPPacket{
			Version:        ver,
			VRID:           uint8(vi.cfg.GroupID),
			Priority:       uint8(priority),
			MaxAdvertInt:   maxAdvert,
			IPAddresses:    v4Addrs,
			NoPseudoHeader: noPseudo,
		}
		if err := sendPacketFn(vi, pkt, false); err != nil {
			vi.recordAdvertTXError(false, err)
		} else {
			vi.recordAdvertTXSuccess(false)
			sentAny = true
		}
	}

	// Send IPv6 advertisement if we have any IPv6 VIPs.
	if len(v6Addrs) > 0 {
		maxAdvert := uint16(advertCS) // ms → centiseconds
		pkt := &VRRPPacket{
			Version:      vrrpVersion,
			VRID:         uint8(vi.cfg.GroupID),
			Priority:     uint8(priority),
			MaxAdvertInt: maxAdvert,
			IPAddresses:  v6Addrs,
		}
		if err := sendPacketFn(vi, pkt, true); err != nil {
			vi.recordAdvertTXError(true, err)
		} else {
			vi.recordAdvertTXSuccess(true)
			sentAny = true
		}
	}

	if sentAny {
		vi.mu.Lock()
		vi.wireAdvertIntervalMS = advertMS
		vi.sendSeq++
		vi.mu.Unlock()
	}
	if sendPacketDone != nil {
		sendPacketDone(vi)
	}
}

// sendPacket sends a VRRP advertisement via the per-instance raw socket.
// sendPacketFn is the seam sendAdvert emits through. Production is
// (*vrrpInstance).sendPacket; tests replace it to observe what a single
// sendAdvert call actually put on the wire.
//
// #8597: it exists because the one-snapshot property of sendAdvert is otherwise
// unobservable. A per-arm locked read silences the race detector and still lets
// the v4 and v6 adverts of ONE call carry different MaxAdverInt values, and the
// only way to state that as a test is to see both packets.
var sendPacketFn = func(vi *vrrpInstance, pkt *VRRPPacket, isIPv6 bool) error {
	return vi.sendPacket(pkt, isIPv6)
}

func (vi *vrrpInstance) sendPacket(pkt *VRRPPacket, isIPv6 bool) error {
	if isIPv6 {
		return vi.sendPacketIPv6(pkt)
	}
	vi.socketMu.RLock()
	rawConn := vi.rawConn
	vi.socketMu.RUnlock()
	if rawConn == nil {
		return nil
	}

	srcIP := vi.getLocalIP()
	if srcIP == nil {
		// Lazy resolve: the interface may not have had an address at socket
		// open time, or the addr-watcher invalidated a flushed source (#2528).
		// Skip VIPs — must send from the primary/base address. The atomic
		// setLocalIP makes this run-loop write race-clean against the
		// receiver-goroutine reads (#2258).
		srcIP = vi.resolveLocalIPv4(vi.vipAddrSet())
		if srcIP != nil {
			vi.setLocalIP(srcIP)
		}
		if srcIP == nil {
			return fmt.Errorf("no IPv4 address on %s", vi.cfg.Interface)
		}
	}

	dstIP := net.IPv4(224, 0, 0, 18)

	data, err := pkt.Marshal(false, srcIP, dstIP)
	if err != nil {
		return err
	}
	if mtu := vi.getIfaceMTU(); mtu > 0 && ipv4HeaderLen+len(data) > mtu {
		return fmt.Errorf("ipv4 VRRP advert %d bytes exceeds interface %s MTU %d",
			ipv4HeaderLen+len(data), vi.cfg.Interface, mtu)
	}

	hdr := &ipv4.Header{
		Version:  4,
		Len:      20,
		TotalLen: 20 + len(data),
		Flags:    ipv4.DontFragment,
		TTL:      255,
		Protocol: vrrpProto,
		Src:      srcIP,
		Dst:      dstIP,
	}

	if err := rawConn.SetMulticastInterface(vi.iface); err != nil {
		return fmt.Errorf("set multicast interface: %w", err)
	}

	cm := &ipv4.ControlMessage{
		IfIndex: vi.iface.Index,
	}

	if err := rawConn.WriteTo(hdr, data, cm); err != nil {
		return fmt.Errorf("writeto: %w", err)
	}

	return nil
}

// sendPacketIPv6 sends a VRRPv3 IPv6 advertisement.
// Source: link-local address, Destination: ff02::12, Hop Limit: 255.
func (vi *vrrpInstance) sendPacketIPv6(pkt *VRRPPacket) error {
	vi.socketMu.RLock()
	conn, send := vi.ipv6Conn, vi.ipv6Send
	vi.socketMu.RUnlock()
	if conn == nil {
		return nil
	}

	srcIP := vi.getLocalIPv6()
	if srcIP == nil {
		// Lazy resolve: deterministically select the lowest link-local
		// address. This happens when the interface didn't have a
		// link-local at openSocket() time (e.g. DAD still running). The
		// atomic setLocalIPv6 makes this run-loop write race-clean against
		// the receiver-goroutine reads (#2258).
		resolved := vi.resolveIPv6LinkLocal(vi.vipAddrSet())
		if resolved != nil {
			vi.setLocalIPv6(resolved)
			srcIP = resolved
			slog.Info("vrrp: late-resolved IPv6 link-local address",
				"key", vi.key(), "addr", srcIP)
		}
		if srcIP == nil {
			return fmt.Errorf("no link-local IPv6 address on %s", vi.cfg.Interface)
		}
	}

	dstIP := net.ParseIP("ff02::12")

	// RFC 5798 §5.2.9 / §6.1: an IPv6 VRRP advertisement lists ALL of the
	// virtual router's addresses, and the FIRST IPvX address in the payload
	// MUST be the virtual router's link-local. srcIP is exactly that
	// link-local (it is also the outer source and the pseudo-header checksum
	// source below, #2644), so prepend it ahead of the configured global
	// VIPs the caller placed in pkt.IPAddresses. Marshal derives the
	// "Count IPvX Addr" wire field from len(IPAddresses) (packet.go), so
	// prepending here bumps the count in lockstep — no separate count math.
	// Build a fresh slice rather than mutating the caller's v6Addrs so a
	// retried send does not prepend twice.
	llFirst := make([]net.IP, 0, len(pkt.IPAddresses)+1)
	llFirst = append(llFirst, srcIP)
	llFirst = append(llFirst, pkt.IPAddresses...)
	pkt.IPAddresses = llFirst

	// The pseudo-header checksum inside data is computed over srcIP. The
	// outer IPv6 source MUST equal srcIP or the receiver's checksum (which
	// is validated against the actual outer source) mismatches and the
	// advert is dropped (#2644).
	data, err := pkt.Marshal(true, srcIP, dstIP)
	if err != nil {
		return err
	}
	// Refuse to emit an IPv6 advert that exceeds the interface MTU (#19453):
	// the kernel would fragment it with Next-Header 44, which peers drop.
	if mtu := vi.getIfaceMTU(); mtu > 0 && ipv6HeaderLen+len(data) > mtu {
		return fmt.Errorf("ipv6 VRRP advert %d bytes exceeds interface %s MTU %d",
			ipv6HeaderLen+len(data), vi.cfg.Interface, mtu)
	}

	// Don't set Zone — the socket already has IPV6_MULTICAST_IF bound
	// to the interface. Setting Zone on the destination can cause EINVAL
	// on some kernels when the socket option is already set.
	dst := &net.IPAddr{
		IP: dstIP,
	}

	// Pin the outer source via IPV6_PKTINFO to the SAME address the
	// checksum was computed over (#2644). Without this the kernel selects
	// the outer source independently (RFC 6724) on the wildcard-bound
	// socket and can pick a different link-local than srcIP. IfIndex
	// scopes the link-local source to the VRRP interface (link-locals are
	// zone-scoped) and keeps the egress interface deterministic.
	cm := &ipv6.ControlMessage{
		Src:     srcIP,
		IfIndex: vi.iface.Index,
	}
	if send == nil {
		// Defensive: a wired ipv6Conn without a send seam should not
		// happen (openSocket sets both together), but fall back to the
		// raw conn rather than panic.
		if _, err := conn.WriteTo(data, dst); err != nil {
			return fmt.Errorf("ipv6 writeto: %w", err)
		}
		return nil
	}
	if err := send(data, cm, dst); err != nil {
		return fmt.Errorf("ipv6 writeto: %w", err)
	}

	return nil
}

// maxAdvertIntCentiseconds9039 is the largest value the VRRPv3 Max Advert Int
// field can carry: it is 12 bits of centiseconds, masked with 0x0FFF by
// packet.go. Spelled once here so the clamp and the mask cannot drift apart.
const maxAdvertIntCentiseconds9039 = 0x0FFF
