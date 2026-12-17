package dhcprelay

import (
	"context"
	"log/slog"
	"net"
	"sync"

	"github.com/insomniacslk/dhcp/dhcpv4"
)

// udpMsgReader is implemented by *net.UDPConn (and test fakes injecting
// IP_PKTINFO ancillary metadata). Using a behavioral interface instead of a
// *net.UDPConn concrete assertion keeps net.PacketConn fakes working.
type udpMsgReader interface {
	ReadMsgUDP(b, oob []byte) (n, oobn, flags int, addr *net.UDPAddr, err error)
}

// unicastRequestDispatcher hands off a unicast BOOTREQUEST received on a
// giaddr:67 server socket to the relay session owning ingressIfindex (#19285).
type unicastRequestDispatcher func(ingressIfindex int, data []byte, srcAddr net.Addr) bool

// registerSessionIfindex records proc as the active client-request handler for
// kernel ifindex (#19285). Non-positive ifindexes are ignored.
func (m *Manager) registerSessionIfindex(ifindex int, proc *clientRequestProcessor) {
	if ifindex <= 0 || proc == nil {
		return
	}
	m.mu.Lock()
	if m.sessionsByIfindex == nil {
		m.sessionsByIfindex = make(map[int]*clientRequestProcessor)
	}
	m.sessionsByIfindex[ifindex] = proc
	m.mu.Unlock()
}

// unregisterSessionIfindex removes proc for ifindex if it is still the active
// registration (pointer identity prevents a torn-down session from deleting a
// replacement's entry).
func (m *Manager) unregisterSessionIfindex(ifindex int, proc *clientRequestProcessor) {
	if ifindex <= 0 || proc == nil {
		return
	}
	m.mu.Lock()
	if m.sessionsByIfindex[ifindex] == proc {
		delete(m.sessionsByIfindex, ifindex)
	}
	m.mu.Unlock()
}

// dispatchUnicastRequest routes a unicast BOOTREQUEST received on a giaddr:67
// server socket to the clientRequestProcessor owning the packet's kernel
// IP_PKTINFO ingress ifindex (#19285). Returns true when a live relay session
// owns ingressIfindex (and took ownership of the packet), or false when the
// packet arrived on a non-relay interface (e.g. WAN) or without valid pktinfo,
// leaving it on the fail-closed server-reply path.
func (m *Manager) dispatchUnicastRequest(ingressIfindex int, data []byte, srcAddr net.Addr) bool {
	if ingressIfindex <= 0 {
		return false
	}
	m.mu.Lock()
	proc := m.sessionsByIfindex[ingressIfindex]
	m.mu.Unlock()
	if proc == nil {
		return false
	}
	proc.process(data, srcAddr)
	return true
}

// clientRequestProcessor owns one relay session's client->server forwarding
// pipeline (rate limiter, per-sender fairness, HA gate, trust-option-82
// anti-spoofing, hop limit, pending recording, and upstream send). Both the
// client wildcard listener (conn, 0.0.0.0:67) and unicast BOOTREQUESTs
// captured on any relay's giaddr:67 serverConn (#19285) converge here under
// mu so both paths enforce identical security and DoS invariants.
type clientRequestProcessor struct {
	mu              sync.Mutex
	ctx             context.Context
	m               *Manager
	ir              *interfaceRelay
	giaddr          net.IP
	servers         []*net.UDPAddr
	serverConn      net.PacketConn
	rateBucket      *tokenBucket
	fair            *fairLimiter[fairSenderKeyV4]
	warnedRateLimit bool
}

// newClientRequestProcessor constructs a per-session DHCPv4 client request
// processor sharing the manager's clock seam.
func newClientRequestProcessor(ctx context.Context, m *Manager, ir *interfaceRelay,
	giaddr net.IP, servers []*net.UDPAddr, serverConn net.PacketConn) *clientRequestProcessor {
	return &clientRequestProcessor{
		ctx:        ctx,
		m:          m,
		ir:         ir,
		giaddr:     giaddr,
		servers:    servers,
		serverConn: serverConn,
		// #5670: per-interface ingress rate limiter.
		rateBucket: newTokenBucket(ir.maxPacketRate, relayBurstFor(ir.maxPacketRate), m.now),
		// #16087 fold: per-sender fairness (wire-peeked chaddr) ahead of the aggregate.
		fair: newFairLimiter[fairSenderKeyV4](ir.maxPacketRate, m.now),
	}
}

// drain waits for any in-flight external process call to finish after the
// session context has been cancelled and unregistered, establishing full
// quiescence before Apply Phase 2.5 adopts counters/pending state or Stop
// returns (#19285).
func (p *clientRequestProcessor) drain() {
	p.mu.Lock()
	p.mu.Unlock()
}

func (p *clientRequestProcessor) process(data []byte, srcAddr net.Addr) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.ctx.Err() != nil {
		return
	}

	ir := p.ir
	ifaceName := ir.ifaceName

	// #16087 fold 2: fairness+aggregate composed gate BEFORE the parse. The v4
	// sender key (chaddr) sits at a fixed RFC 951 offset in the BOOTP header,
	// so it is peeked from the wire bytes — still pre-parse — and
	// admitWithAggregate runs fairness first, then the aggregate (at tiny
	// rates, the waiter-rotation handoff). No refund exists: the aggregate
	// stays a hard pre-parse bound on parsed work. Truncated/headerless
	// datagrams share fairUnknownSenderV4.
	fairKey, fok := fairSenderKeyFromWire(data)
	if !fok {
		fairKey = fairUnknownSenderV4
	}
	if !p.fair.admitWithAggregate(fairKey, p.rateBucket) {
		ir.requestsDroppedRateLimit.Add(1)
		if !p.warnedRateLimit {
			slog.Warn("dhcp-relay: client request rate limit exceeded, dropping excess",
				"interface", ifaceName, "rate_pps", ir.maxPacketRate, "src", srcAddr)
			p.warnedRateLimit = true
		} else {
			slog.Debug("dhcp-relay: client request rate limit exceeded, dropping",
				"interface", ifaceName, "src", srcAddr)
		}
		return
	}

	pkt, err := dhcpv4.FromBytes(data)
	if err != nil {
		slog.Debug("dhcp-relay: invalid DHCP packet",
			"interface", ifaceName, "src", srcAddr, "err", err)
		return
	}

	// Only relay client -> server messages (BOOTREQUEST).
	if pkt.OpCode != dhcpv4.OpcodeBootRequest {
		return
	}

	msgType := pkt.MessageType()
	if !clientRequestRelayable(msgType) {
		return
	}

	// #2456: HA master-state gate. On a shared client segment both the cluster
	// MASTER and the BACKUP node receive the client broadcast; only the MASTER
	// for this interface's redundancy group may forward it upstream.
	if !p.m.shouldRelay(ifaceName) {
		ir.requestsDroppedBackup.Add(1)
		slog.Debug("dhcp-relay: not master for interface, dropping client request",
			"interface", ifaceName,
			"type", msgType,
			"client_mac", pkt.ClientHWAddr)
		return
	}

	// RFC 1542 §4.1.1 / RFC 3046 relay chaining (#5071), RFC 3046 §2.1
	// anti-spoofing (#5414), and trusted downstream L2 Option 82 preservation
	// (#19516): capture conditions BEFORE any mutation.
	giSet := giaddrIsSet(pkt.GatewayIPAddr)
	hasOpt82 := hasOption82(pkt)
	chained := ir.trustOption82 && giSet
	trustedL2Opt82 := ir.trustOption82 && !giSet && hasOpt82
	forgedGiaddr := !ir.trustOption82 && giSet
	forgedGiaddrValue := pkt.GatewayIPAddr

	// Enforce the RFC 1542 §4.1.1 hop limit BEFORE incrementing (#4309).
	if pkt.HopCount >= ir.maxHopCount {
		ir.requestsDroppedMaxHops.Add(1)
		slog.Warn("dhcp-relay: hop count exceeded, dropping",
			"interface", ifaceName, "hops", pkt.HopCount, "limit", ir.maxHopCount)
		return
	}
	pkt.HopCount++

	preserveOption82 := false
	switch {
	case chained:
		// Trusted downstream L3 relay: preserve both giaddr and Option 82.
		preserveOption82 = true
		slog.Debug("dhcp-relay: preserving downstream giaddr and Option 82 (relay chain)",
			"interface", ifaceName,
			"giaddr", pkt.GatewayIPAddr, "hops", pkt.HopCount)
	case trustedL2Opt82:
		// Trusted downstream L2 DHCP-snooping agent (RFC 3046 §2.1 / Junos
		// `overrides trust-option-82`): stamp this relay's giaddr so the
		// server replies here, preserve the downstream Option 82 untouched,
		// and retain it on the server reply (RFC 3046 §2.2).
		preserveOption82 = true
		pkt.GatewayIPAddr = p.giaddr
		slog.Debug("dhcp-relay: stamping giaddr and preserving trusted downstream Option 82",
			"interface", ifaceName,
			"giaddr", pkt.GatewayIPAddr, "hops", pkt.HopCount)
	default:
		if forgedGiaddr {
			ir.requestsUntrustedGiaddrReset.Add(1)
			slog.Debug("dhcp-relay: untrusted client-forged giaddr reset "+
				"(RFC 3046 anti-spoofing)",
				"interface", ifaceName,
				"client_mac", pkt.ClientHWAddr,
				"forged_giaddr", forgedGiaddrValue, "src", srcAddr)
		} else if !ir.trustOption82 && hasOpt82 {
			slog.Debug("dhcp-relay: replacing untrusted client-supplied Option 82 "+
				"(RFC 3046 anti-spoofing)",
				"interface", ifaceName,
				"client_mac", pkt.ClientHWAddr, "src", srcAddr)
		}
		pkt.GatewayIPAddr = p.giaddr
		addOption82(pkt, ifaceName)
	}

	// Re-check session liveness right before mutating pending/sending so a
	// cancellation racing with parse/gate does not record an orphaned binding,
	// write to a closed serverConn, or falsely increment requestsRelayed.
	if p.ctx.Err() != nil {
		return
	}

	// #6562 / #19516: record this transaction as outstanding (with ciaddr and
	// Option 82 authorship) BEFORE writing it upstream.
	insertPendingWithOption82(ir.pending, pkt, preserveOption82)

	// Unicast the modified packet to each server in the active group.
	// Count one relayed request iff at least one upstream send succeeds, and
	// expose per-destination send failures separately (#20694).
	relayData := pkt.ToBytes()
	sentAny := false
	for _, srv := range p.servers {
		if _, err := p.serverConn.WriteTo(relayData, srv); err != nil {
			ir.requestsSendFailed.Add(1)
			slog.Warn("dhcp-relay: send to server failed",
				"interface", ifaceName,
				"server", srv, "err", err)
		} else {
			sentAny = true
		}
	}
	if sentAny {
		ir.requestsRelayed.Add(1)
	}
}

// hasOption82 reports whether pkt carries a non-empty Option 82 (Relay Agent
// Information, RFC 3046). Under RFC 3046 §2.0 an Option 82 must contain at
// least one sub-option, so an absent or zero-length option is treated as not
// present.
func hasOption82(pkt *dhcpv4.DHCPv4) bool {
	return pkt != nil && len(pkt.Options.Get(option82)) > 0
}
