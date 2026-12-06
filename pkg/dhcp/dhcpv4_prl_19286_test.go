package dhcp

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv4"
	"github.com/insomniacslk/dhcp/dhcpv4/nclient4"
)

type capturedV4Packet struct {
	raw  []byte
	dest net.Addr
}

// memPacketConn is an in-memory net.PacketConn endpoint paired with a peer.
// It lets unit tests drive the real nclient4.Client + doDHCPv4WithClient
// wire exchange without raw sockets, root privileges, or OS UDP ports.
type memPacketConn struct {
	localAddr net.Addr
	in        chan capturedV4Packet
	peer      *memPacketConn

	mu       sync.Mutex
	closed   bool
	closedCh chan struct{}
	sent     []capturedV4Packet
}

func newMemPacketConnPair(clientAddr, serverAddr *net.UDPAddr) (*memPacketConn, *memPacketConn) {
	c := &memPacketConn{
		localAddr: clientAddr,
		in:        make(chan capturedV4Packet, 16),
		closedCh:  make(chan struct{}),
	}
	s := &memPacketConn{
		localAddr: serverAddr,
		in:        make(chan capturedV4Packet, 16),
		closedCh:  make(chan struct{}),
	}
	c.peer = s
	s.peer = c
	return c, s
}

func (c *memPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case pkt := <-c.in:
		n := copy(p, pkt.raw)
		return n, pkt.dest, nil
	case <-c.closedCh:
		return 0, nil, net.ErrClosed
	}
}

func (c *memPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	cp := append([]byte(nil), p...)
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return 0, net.ErrClosed
	}
	c.sent = append(c.sent, capturedV4Packet{raw: cp, dest: addr})
	c.mu.Unlock()

	c.peer.mu.Lock()
	peerClosed := c.peer.closed
	c.peer.mu.Unlock()
	if peerClosed {
		return 0, net.ErrClosed
	}
	select {
	case c.peer.in <- capturedV4Packet{raw: cp, dest: addr}:
		return len(p), nil
	case <-c.peer.closedCh:
		return 0, net.ErrClosed
	}
}

func (c *memPacketConn) Close() error {
	c.mu.Lock()
	if !c.closed {
		c.closed = true
		close(c.closedCh)
	}
	c.mu.Unlock()
	return nil
}

func (c *memPacketConn) LocalAddr() net.Addr              { return c.localAddr }
func (c *memPacketConn) SetDeadline(time.Time) error      { return nil }
func (c *memPacketConn) SetReadDeadline(time.Time) error  { return nil }
func (c *memPacketConn) SetWriteDeadline(time.Time) error { return nil }

func (c *memPacketConn) sentPackets() []capturedV4Packet {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]capturedV4Packet, len(c.sent))
	copy(out, c.sent)
	return out
}

// prlHonoringV4ServerConfig configures a mock DHCPv4 server that strictly
// follows RFC 2132 §9.8: optional parameters (Option 121, 249, 3, 6, 58, 59)
// are included in OFFER/ACK ONLY when the client's raw wire Option 55 (PRL)
// explicitly requests that option code.
type prlHonoringV4ServerConfig struct {
	serverID        net.IP
	yourIP          net.IP
	subnetMask      net.IPMask
	fallbackRouter  net.IP // Option 3 (must be superseded by 121/249)
	dns             net.IP
	leaseTime       time.Duration
	t1              time.Duration // Option 58 (only sent if 58 in PRL)
	t2              time.Duration // Option 59 (only sent if 59 in PRL)
	classless121    dhcpv4.Routes // Option 121 (only sent if 121 in PRL)
	legacy249Routes dhcpv4.Routes // Option 249 (only sent if 249 in PRL)
}

func startPRLHonoringV4Server(t *testing.T, serverConn *memPacketConn, cfg prlHonoringV4ServerConfig) func() {
	t.Helper()
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		buf := make([]byte, 2048)
		for {
			n, _, err := serverConn.ReadFrom(buf)
			if err != nil {
				return
			}
			req, err := dhcpv4.FromBytes(buf[:n])
			if err != nil {
				continue
			}
			var replyType dhcpv4.MessageType
			switch req.MessageType() {
			case dhcpv4.MessageTypeDiscover:
				replyType = dhcpv4.MessageTypeOffer
			case dhcpv4.MessageTypeRequest:
				replyType = dhcpv4.MessageTypeAck
			default:
				continue
			}

			rawPRL := req.Options[uint8(dhcpv4.OptionParameterRequestList)]
			hasPRL := func(code uint8) bool {
				return bytes.IndexByte(rawPRL, code) >= 0
			}

			mods := []dhcpv4.Modifier{
				dhcpv4.WithMessageType(replyType),
				dhcpv4.WithYourIP(cfg.yourIP),
				dhcpv4.WithOption(dhcpv4.OptServerIdentifier(cfg.serverID)),
				dhcpv4.WithOption(dhcpv4.OptIPAddressLeaseTime(cfg.leaseTime)),
			}
			if hasPRL(uint8(dhcpv4.OptionSubnetMask)) {
				mods = append(mods, dhcpv4.WithNetmask(cfg.subnetMask))
			}
			if hasPRL(uint8(dhcpv4.OptionRouter)) && cfg.fallbackRouter != nil {
				mods = append(mods, dhcpv4.WithOption(dhcpv4.OptRouter(cfg.fallbackRouter)))
			}
			if hasPRL(uint8(dhcpv4.OptionDomainNameServer)) && cfg.dns != nil {
				mods = append(mods, dhcpv4.WithOption(dhcpv4.OptDNS(cfg.dns)))
			}
			if hasPRL(uint8(dhcpv4.OptionClasslessStaticRoute)) && len(cfg.classless121) > 0 {
				mods = append(mods, dhcpv4.WithOption(dhcpv4.OptClasslessStaticRoute(cfg.classless121...)))
			}
			if hasPRL(uint8(optionMSClasslessStaticRoute)) && len(cfg.legacy249Routes) > 0 {
				mods = append(mods, dhcpv4.WithOption(dhcpv4.OptGeneric(optionMSClasslessStaticRoute, cfg.legacy249Routes.ToBytes())))
			}
			if hasPRL(uint8(dhcpv4.OptionRenewTimeValue)) && cfg.t1 > 0 {
				mods = append(mods, dhcpv4.WithOption(dhcpv4.OptGeneric(dhcpv4.OptionRenewTimeValue, dhcpv4.Duration(cfg.t1).ToBytes())))
			}
			if hasPRL(uint8(dhcpv4.OptionRebindingTimeValue)) && cfg.t2 > 0 {
				mods = append(mods, dhcpv4.WithOption(dhcpv4.OptGeneric(dhcpv4.OptionRebindingTimeValue, dhcpv4.Duration(cfg.t2).ToBytes())))
			}

			resp, err := dhcpv4.NewReplyFromRequest(req, mods...)
			if err != nil {
				continue
			}
			_, _ = serverConn.WriteTo(resp.ToBytes(), &net.UDPAddr{IP: net.IPv4bcast, Port: nclient4.ClientPort})
		}
	}()
	return func() {
		_ = serverConn.Close()
		wg.Wait()
	}
}

func assertWirePRL19286(t *testing.T, label string, raw []byte) *dhcpv4.DHCPv4 {
	t.Helper()
	pkt, err := dhcpv4.FromBytes(raw)
	if err != nil {
		t.Fatalf("%s: dhcpv4.FromBytes failed: %v", label, err)
	}
	gotPRL := pkt.Options[uint8(dhcpv4.OptionParameterRequestList)]
	wantPRL := []byte{
		uint8(dhcpv4.OptionSubnetMask),           // 1
		uint8(dhcpv4.OptionClasslessStaticRoute), // 121
		uint8(optionMSClasslessStaticRoute),      // 249
		uint8(dhcpv4.OptionRouter),               // 3
		uint8(dhcpv4.OptionDomainNameServer),     // 6
		uint8(dhcpv4.OptionDomainName),           // 15
		uint8(dhcpv4.OptionRenewTimeValue),       // 58
		uint8(dhcpv4.OptionRebindingTimeValue),   // 59
	}
	if !slices.Equal(gotPRL, wantPRL) {
		t.Errorf("%s: wire Option 55 (PRL) = %v, want %v", label, gotPRL, wantPRL)
	}

	// Verify no duplicate option codes appear on the wire.
	seen := make(map[byte]bool, len(gotPRL))
	for _, b := range gotPRL {
		if seen[b] {
			t.Errorf("%s: duplicate option code %d in wire Option 55 (PRL): %v", label, b, gotPRL)
		}
		seen[b] = true
	}

	// Verify RFC 3442 ordering: Option 121 and 249 both appear ahead of Option 3.
	idx121 := bytes.IndexByte(gotPRL, uint8(dhcpv4.OptionClasslessStaticRoute))
	idx249 := bytes.IndexByte(gotPRL, uint8(optionMSClasslessStaticRoute))
	idx3 := bytes.IndexByte(gotPRL, uint8(dhcpv4.OptionRouter))
	if idx121 < 0 || idx3 < 0 || idx121 > idx3 {
		t.Errorf("%s: Option 121 (idx=%d) must appear before Option 3 (idx=%d) in PRL %v", label, idx121, idx3, gotPRL)
	}
	if idx249 < 0 || idx249 > idx3 {
		t.Errorf("%s: Option 249 (idx=%d) must appear before Option 3 (idx=%d) in PRL %v", label, idx249, idx3, gotPRL)
	}
	return pkt
}

// TestDHCPv4PRLWireBytesAcquireRenewRebind19286 pins #19286 end-to-end across
// DISCOVER, SELECTING REQUEST, RENEWING REQUEST, and REBINDING REQUEST against
// a strict PRL-honoring DHCPv4 server.
//
// RED-on-revert: without withV4ParameterRequestList(), DISCOVER, REQUEST,
// RENEW, and REBIND all emit Option 55 = {1, 3, 15, 6}; the PRL-honoring
// server omits Option 121, 58, and 59, leaving ClasslessRoutes empty, Gateway
// set to the Option-3 fallback (198.51.100.99), and RenewAt/RebindAt zero.
func TestDHCPv4PRLWireBytesAcquireRenewRebind19286(t *testing.T) {
	hw := net.HardwareAddr{0x02, 0x00, 0x00, 0x19, 0x28, 0x60}

	m := &Manager{
		v4opts: map[string]*DHCPv4Options{
			"wan0": {LeaseTime: 7200},
		},
	}

	// 1) Acquire (DISCOVER -> OFFER -> REQUEST -> ACK) + Renew (T1 unicast)
	// against primary granting server 192.0.2.1.
	clientConn, serverConn := newMemPacketConnPair(
		&net.UDPAddr{IP: net.IPv4zero, Port: nclient4.ClientPort},
		&net.UDPAddr{IP: net.ParseIP("192.0.2.1"), Port: nclient4.ServerPort},
	)
	stopPrimary := startPRLHonoringV4Server(t, serverConn, prlHonoringV4ServerConfig{
		serverID:       net.ParseIP("192.0.2.1"),
		yourIP:         net.ParseIP("192.0.2.50"),
		subnetMask:     net.IPMask{255, 255, 255, 0},
		fallbackRouter: net.ParseIP("198.51.100.99"),
		dns:            net.ParseIP("192.0.2.53"),
		leaseTime:      3600 * time.Second,
		t1:             1200 * time.Second,
		t2:             3000 * time.Second,
		classless121: dhcpv4.Routes{
			{Dest: mustCIDR(t, "0.0.0.0/0"), Router: net.ParseIP("192.0.2.1")},
			{Dest: mustCIDR(t, "10.20.0.0/16"), Router: net.ParseIP("192.0.2.9")},
		},
	})
	defer stopPrimary()

	client, err := nclient4.NewWithConn(clientConn, hw,
		nclient4.WithTimeout(500*time.Millisecond),
		nclient4.WithRetry(1),
	)
	if err != nil {
		t.Fatalf("nclient4.NewWithConn: %v", err)
	}
	defer client.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	acquired, err := m.doDHCPv4WithClient(ctx, client, "wan0", exchangeAcquire, nil)
	if err != nil {
		t.Fatalf("doDHCPv4WithClient(acquire): %v", err)
	}

	sentAfterAcquire := clientConn.sentPackets()
	if len(sentAfterAcquire) != 2 {
		t.Fatalf("acquire sent %d packets, want 2 (DISCOVER + REQUEST)", len(sentAfterAcquire))
	}
	discPkt := assertWirePRL19286(t, "DISCOVER", sentAfterAcquire[0].raw)
	if discPkt.MessageType() != dhcpv4.MessageTypeDiscover {
		t.Errorf("packet 0 type = %s, want DISCOVER", discPkt.MessageType())
	}
	if gotLT := discPkt.IPAddressLeaseTime(0); gotLT != 7200*time.Second {
		t.Errorf("DISCOVER lease-time modifier = %v, want 7200s", gotLT)
	}

	reqPkt := assertWirePRL19286(t, "SELECTING REQUEST", sentAfterAcquire[1].raw)
	if reqPkt.MessageType() != dhcpv4.MessageTypeRequest {
		t.Errorf("packet 1 type = %s, want REQUEST", reqPkt.MessageType())
	}
	if gotLT := reqPkt.IPAddressLeaseTime(0); gotLT != 7200*time.Second {
		t.Errorf("SELECTING REQUEST lease-time modifier = %v, want 7200s", gotLT)
	}

	if acquired.Gateway != netip.MustParseAddr("192.0.2.1") {
		t.Errorf("acquired.Gateway = %v, want 192.0.2.1 (option 121 default, NOT option-3 fallback 198.51.100.99)", acquired.Gateway)
	}
	wantRoute := LeaseRoute{Destination: netip.MustParsePrefix("10.20.0.0/16"), Gateway: netip.MustParseAddr("192.0.2.9")}
	if !slices.Equal(acquired.ClasslessRoutes, []LeaseRoute{wantRoute}) {
		t.Errorf("acquired.ClasslessRoutes = %v, want [%+v]", acquired.ClasslessRoutes, wantRoute)
	}
	if acquired.RenewAt != 1200*time.Second {
		t.Errorf("acquired.RenewAt = %v, want 1200s (option 58)", acquired.RenewAt)
	}
	if acquired.RebindAt != 3000*time.Second {
		t.Errorf("acquired.RebindAt = %v, want 3000s (option 59)", acquired.RebindAt)
	}

	// 2) T1 RENEW (unicast to 192.0.2.1:67).
	renewed, err := m.doDHCPv4WithClient(ctx, client, "wan0", exchangeRenew, acquired)
	if err != nil {
		t.Fatalf("doDHCPv4WithClient(renew): %v", err)
	}

	sentAfterRenew := clientConn.sentPackets()
	if len(sentAfterRenew) != 3 {
		t.Fatalf("after renew sent %d packets, want 3", len(sentAfterRenew))
	}
	renewCap := sentAfterRenew[2]
	if gotDest := renewCap.dest.String(); gotDest != "192.0.2.1:67" {
		t.Errorf("RENEW dest = %s, want 192.0.2.1:67 (unicast to granting server)", gotDest)
	}
	renewPkt := assertWirePRL19286(t, "RENEWING REQUEST", renewCap.raw)
	if renewPkt.MessageType() != dhcpv4.MessageTypeRequest {
		t.Errorf("RENEW type = %s, want REQUEST", renewPkt.MessageType())
	}
	if !renewPkt.ClientIPAddr.Equal(net.ParseIP("192.0.2.50")) {
		t.Errorf("RENEW ciaddr = %v, want 192.0.2.50", renewPkt.ClientIPAddr)
	}
	if renewPkt.RequestedIPAddress() != nil {
		t.Errorf("RENEW unexpectedly set RequestedIPAddress = %v", renewPkt.RequestedIPAddress())
	}
	if renewPkt.ServerIdentifier() != nil {
		t.Errorf("RENEW unexpectedly set ServerIdentifier = %v", renewPkt.ServerIdentifier())
	}
	if renewed.Gateway != netip.MustParseAddr("192.0.2.1") {
		t.Errorf("renewed.Gateway = %v, want 192.0.2.1 (option 121)", renewed.Gateway)
	}
	if !slices.Equal(renewed.ClasslessRoutes, []LeaseRoute{wantRoute}) {
		t.Errorf("renewed.ClasslessRoutes = %v, want [%+v]", renewed.ClasslessRoutes, wantRoute)
	}
	if renewed.RenewAt != 1200*time.Second || renewed.RebindAt != 3000*time.Second {
		t.Errorf("renewed T1/T2 = (%v, %v), want (1200s, 3000s)", renewed.RenewAt, renewed.RebindAt)
	}

	// 3) T2 REBIND (broadcast to 255.255.255.255:67) answered by failover
	// partner 192.0.2.2 with updated classless route and T1/T2 timers.
	rebindClientConn, rebindServerConn := newMemPacketConnPair(
		&net.UDPAddr{IP: net.IPv4zero, Port: nclient4.ClientPort},
		&net.UDPAddr{IP: net.ParseIP("192.0.2.2"), Port: nclient4.ServerPort},
	)
	stopPartner := startPRLHonoringV4Server(t, rebindServerConn, prlHonoringV4ServerConfig{
		serverID:       net.ParseIP("192.0.2.2"),
		yourIP:         net.ParseIP("192.0.2.50"),
		subnetMask:     net.IPMask{255, 255, 255, 0},
		fallbackRouter: net.ParseIP("198.51.100.99"),
		dns:            net.ParseIP("192.0.2.54"),
		leaseTime:      3600 * time.Second,
		t1:             1500 * time.Second,
		t2:             3100 * time.Second,
		classless121: dhcpv4.Routes{
			{Dest: mustCIDR(t, "0.0.0.0/0"), Router: net.ParseIP("192.0.2.2")},
			{Dest: mustCIDR(t, "10.30.0.0/16"), Router: net.ParseIP("192.0.2.10")},
		},
	})
	defer stopPartner()

	rebindClient, err := nclient4.NewWithConn(rebindClientConn, hw,
		nclient4.WithTimeout(500*time.Millisecond),
		nclient4.WithRetry(1),
	)
	if err != nil {
		t.Fatalf("nclient4.NewWithConn(rebind): %v", err)
	}
	defer rebindClient.Close()

	rebound, err := m.doDHCPv4WithClient(ctx, rebindClient, "wan0", exchangeRebind, renewed)
	if err != nil {
		t.Fatalf("doDHCPv4WithClient(rebind): %v", err)
	}

	rebindSent := rebindClientConn.sentPackets()
	if len(rebindSent) != 1 {
		t.Fatalf("rebind sent %d packets, want 1", len(rebindSent))
	}
	if gotDest := rebindSent[0].dest.String(); gotDest != "255.255.255.255:67" {
		t.Errorf("REBIND dest = %s, want 255.255.255.255:67 (broadcast)", gotDest)
	}
	rebindPkt := assertWirePRL19286(t, "REBINDING REQUEST", rebindSent[0].raw)
	if rebindPkt.MessageType() != dhcpv4.MessageTypeRequest {
		t.Errorf("REBIND type = %s, want REQUEST", rebindPkt.MessageType())
	}
	if rebound.Gateway != netip.MustParseAddr("192.0.2.2") {
		t.Errorf("rebound.Gateway = %v, want 192.0.2.2 (partner option 121)", rebound.Gateway)
	}
	wantPartnerRoute := LeaseRoute{Destination: netip.MustParsePrefix("10.30.0.0/16"), Gateway: netip.MustParseAddr("192.0.2.10")}
	if !slices.Equal(rebound.ClasslessRoutes, []LeaseRoute{wantPartnerRoute}) {
		t.Errorf("rebound.ClasslessRoutes = %v, want [%+v]", rebound.ClasslessRoutes, wantPartnerRoute)
	}
	if rebound.RenewAt != 1500*time.Second || rebound.RebindAt != 3100*time.Second {
		t.Errorf("rebound T1/T2 = (%v, %v), want (1500s, 3100s)", rebound.RenewAt, rebound.RebindAt)
	}
	if rebound.serverID != netip.MustParseAddr("192.0.2.2") {
		t.Errorf("rebound.serverID = %v, want 192.0.2.2", rebound.serverID)
	}
}

// TestDHCPv4PRLLegacyOption249PRLHonoringServer19286 verifies that a server
// supporting only legacy Microsoft option 249 (and honoring Option 55 PRL)
// delivers option 249 on both acquire and renew.
func TestDHCPv4PRLLegacyOption249PRLHonoringServer19286(t *testing.T) {
	hw := net.HardwareAddr{0x02, 0x00, 0x00, 0x19, 0x28, 0x61}
	m := &Manager{v4opts: map[string]*DHCPv4Options{}}

	clientConn, serverConn := newMemPacketConnPair(
		&net.UDPAddr{IP: net.IPv4zero, Port: nclient4.ClientPort},
		&net.UDPAddr{IP: net.ParseIP("192.0.2.1"), Port: nclient4.ServerPort},
	)
	stopServer := startPRLHonoringV4Server(t, serverConn, prlHonoringV4ServerConfig{
		serverID:       net.ParseIP("192.0.2.1"),
		yourIP:         net.ParseIP("192.0.2.60"),
		subnetMask:     net.IPMask{255, 255, 255, 0},
		fallbackRouter: net.ParseIP("198.51.100.99"),
		leaseTime:      1800 * time.Second,
		legacy249Routes: dhcpv4.Routes{
			{Dest: mustCIDR(t, "0.0.0.0/0"), Router: net.ParseIP("192.0.2.1")},
			{Dest: mustCIDR(t, "172.16.0.0/12"), Router: net.ParseIP("192.0.2.8")},
		},
	})
	defer stopServer()

	client, err := nclient4.NewWithConn(clientConn, hw,
		nclient4.WithTimeout(500*time.Millisecond),
		nclient4.WithRetry(1),
	)
	if err != nil {
		t.Fatalf("nclient4.NewWithConn: %v", err)
	}
	defer client.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	acquired, err := m.doDHCPv4WithClient(ctx, client, "wan0", exchangeAcquire, nil)
	if err != nil {
		t.Fatalf("acquire: %v", err)
	}
	wantRoute := LeaseRoute{Destination: netip.MustParsePrefix("172.16.0.0/12"), Gateway: netip.MustParseAddr("192.0.2.8")}
	if acquired.Gateway != netip.MustParseAddr("192.0.2.1") {
		t.Errorf("acquired.Gateway = %v, want 192.0.2.1 (option 249, NOT option 3)", acquired.Gateway)
	}
	if !slices.Equal(acquired.ClasslessRoutes, []LeaseRoute{wantRoute}) {
		t.Errorf("acquired.ClasslessRoutes = %v, want [%+v]", acquired.ClasslessRoutes, wantRoute)
	}

	renewed, err := m.doDHCPv4WithClient(ctx, client, "wan0", exchangeRenew, acquired)
	if err != nil {
		t.Fatalf("renew: %v", err)
	}
	if renewed.Gateway != netip.MustParseAddr("192.0.2.1") {
		t.Errorf("renewed.Gateway = %v, want 192.0.2.1 (option 249)", renewed.Gateway)
	}
	if !slices.Equal(renewed.ClasslessRoutes, []LeaseRoute{wantRoute}) {
		t.Errorf("renewed.ClasslessRoutes = %v, want [%+v]", renewed.ClasslessRoutes, wantRoute)
	}
}

// TestDHCPv4PRLModifierIdempotentNoDuplicates19286 pins that replacing Option 55
// via withV4ParameterRequestList is idempotent across direct builders and
// repeated applications — specifically guarding against insomniacslk/dhcp's
// OptionCodeList.Has interface-equality pitfall with GenericOptionCode(249).
func TestDHCPv4PRLModifierIdempotentNoDuplicates19286(t *testing.T) {
	hw := net.HardwareAddr{0x02, 0x00, 0x00, 0x19, 0x28, 0x62}
	prev := &Lease{
		Interface: "wan0",
		Family:    AFInet,
		Address:   netip.MustParsePrefix("192.0.2.50/24"),
		serverID:  netip.MustParseAddr("192.0.2.1"),
		LeaseTime: 3600 * time.Second,
	}

	disc, err := dhcpv4.NewDiscovery(hw, buildDHCPv4Modifiers(&DHCPv4Options{LeaseTime: 900})...)
	if err != nil {
		t.Fatalf("NewDiscovery: %v", err)
	}
	assertWirePRL19286(t, "NewDiscovery", disc.ToBytes())

	offer, err := dhcpv4.NewReplyFromRequest(disc,
		dhcpv4.WithMessageType(dhcpv4.MessageTypeOffer),
		dhcpv4.WithYourIP(net.ParseIP("192.0.2.50")),
		dhcpv4.WithOption(dhcpv4.OptServerIdentifier(net.ParseIP("192.0.2.1"))),
	)
	if err != nil {
		t.Fatalf("NewReplyFromRequest: %v", err)
	}
	selReq, err := dhcpv4.NewRequestFromOffer(offer, buildDHCPv4Modifiers(&DHCPv4Options{LeaseTime: 900})...)
	if err != nil {
		t.Fatalf("NewRequestFromOffer: %v", err)
	}
	assertWirePRL19286(t, "NewRequestFromOffer", selReq.ToBytes())

	// Direct buildV4RenewRequest with nil mods must still emit the canonical PRL.
	renewNilMods, err := buildV4RenewRequest(hw, prev, nil)
	if err != nil {
		t.Fatalf("buildV4RenewRequest(nil): %v", err)
	}
	assertWirePRL19286(t, "buildV4RenewRequest(nil)", renewNilMods.ToBytes())

	// Passing buildDHCPv4Modifiers (which also applies withV4ParameterRequestList)
	// must stay idempotent with zero duplicate codes (including option 249).
	renewWithMods, err := buildV4RenewRequest(hw, prev, buildDHCPv4Modifiers(&DHCPv4Options{LeaseTime: 900}))
	if err != nil {
		t.Fatalf("buildV4RenewRequest(mods): %v", err)
	}
	assertWirePRL19286(t, "buildV4RenewRequest(mods)", renewWithMods.ToBytes())
}
