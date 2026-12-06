//go:build linux

package dhcprelay

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv4"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"

	"github.com/psaab/xpf/internal/testguard"
	"github.com/psaab/xpf/pkg/config"
)

const netnsChildEnv19285 = "XPF_DHCPRELAY_NETNS_19285"

// TestParseIPv4PktInfoIfindex19285 pins the IP_PKTINFO control-message parser
// and MSG_CTRUNC guard used by the giaddr:67 server socket to verify ingress
// interface identity (#19285).
func TestParseIPv4PktInfoIfindex19285(t *testing.T) {
	if got := parseIPv4PktInfoIfindex(nil); got != 0 {
		t.Fatalf("nil oob: got %d, want 0", got)
	}
	if got := parseIPv4PktInfoIfindex([]byte{1, 2, 3}); got != 0 {
		t.Fatalf("short oob: got %d, want 0", got)
	}
	// Valid IP_PKTINFO cmsg carrying ifindex 42.
	var info unix.Inet4Pktinfo
	info.Ifindex = 42
	copy(info.Spec_dst[:], net.IPv4(10, 10, 0, 1).To4())
	copy(info.Addr[:], net.IPv4(10, 10, 0, 1).To4())
	oob := unix.PktInfo4(&info)
	if got := parseIPv4PktInfoIfindex(oob); got != 42 {
		t.Fatalf("valid IP_PKTINFO: got %d, want 42", got)
	}
	// Zero and negative ipi_ifindex must be clamped to 0.
	info.Ifindex = 0
	if got := parseIPv4PktInfoIfindex(unix.PktInfo4(&info)); got != 0 {
		t.Fatalf("zero ipi_ifindex: got %d, want 0", got)
	}
	info.Ifindex = -7
	if got := parseIPv4PktInfoIfindex(unix.PktInfo4(&info)); got != 0 {
		t.Fatalf("negative ipi_ifindex: got %d, want 0", got)
	}
	// Truncated IP_PKTINFO payload (len < SizeofInet4Pktinfo) must return 0.
	truncCmsg := make([]byte, unix.CmsgSpace(4))
	binary.NativeEndian.PutUint64(truncCmsg[0:8], uint64(unix.CmsgLen(4)))
	binary.NativeEndian.PutUint32(truncCmsg[8:12], unix.SOL_IP)
	binary.NativeEndian.PutUint32(truncCmsg[12:16], unix.IP_PKTINFO)
	binary.NativeEndian.PutUint32(truncCmsg[16:20], 42)
	if got := parseIPv4PktInfoIfindex(truncCmsg); got != 0 {
		t.Fatalf("truncated IP_PKTINFO payload: got %d, want 0", got)
	}
	// Multi-cmsg OOB where IP_PKTINFO is NOT first must still extract ifindex.
	ttlCmsg := make([]byte, unix.CmsgSpace(4))
	binary.NativeEndian.PutUint64(ttlCmsg[0:8], uint64(unix.CmsgLen(4)))
	binary.NativeEndian.PutUint32(ttlCmsg[8:12], unix.SOL_IP)
	binary.NativeEndian.PutUint32(ttlCmsg[12:16], unix.IP_TTL)
	binary.NativeEndian.PutUint32(ttlCmsg[16:20], 64)
	multiOOB := append(append([]byte(nil), ttlCmsg...), oob...)
	if got := parseIPv4PktInfoIfindex(multiOOB); got != 42 {
		t.Fatalf("multi-cmsg OOB with second IP_PKTINFO: got %d, want 42", got)
	}
	// Wrong cmsg type must be ignored (returns 0).
	wrongType := append([]byte(nil), oob...)
	// Linux cmsghdr layout on 64-bit: len(8), level(4), type(4).
	if unix.SizeofCmsghdr >= 16 {
		binary.NativeEndian.PutUint32(wrongType[12:16], unix.IP_TTL)
		if got := parseIPv4PktInfoIfindex(wrongType); got != 0 {
			t.Fatalf("wrong cmsg type: got %d, want 0", got)
		}
	}
	if isMsgControlTruncated(0) {
		t.Fatal("isMsgControlTruncated(0) = true, want false")
	}
	if !isMsgControlTruncated(unix.MSG_CTRUNC) {
		t.Fatal("isMsgControlTruncated(MSG_CTRUNC) = false, want true")
	}
}

// fakeMsgItem is one queued datagram for fakeMsgConn.ReadMsgUDP.
type fakeMsgItem struct {
	data    []byte
	src     *net.UDPAddr
	ifindex int
	flags   int
}

// fakeMsgConn implements net.PacketConn and udpMsgReader so unit tests can
// inject IP_PKTINFO ingress metadata and MSG_CTRUNC flags without root/netns.
type fakeMsgConn struct {
	*fakeConn
	msgMu sync.Mutex
	msgs  []fakeMsgItem
}

func newFakeMsgConn(items ...fakeMsgItem) *fakeMsgConn {
	return &fakeMsgConn{
		fakeConn: newFakeConn(),
		msgs:     items,
	}
}

func (c *fakeMsgConn) ReadMsgUDP(b, oob []byte) (int, int, int, *net.UDPAddr, error) {
	c.readCalls.Add(1)
	c.msgMu.Lock()
	if len(c.msgs) > 0 {
		item := c.msgs[0]
		c.msgs = c.msgs[1:]
		c.msgMu.Unlock()
		n := copy(b, item.data)
		var oobn int
		if item.ifindex > 0 {
			var info unix.Inet4Pktinfo
			info.Ifindex = int32(item.ifindex)
			oobn = copy(oob, unix.PktInfo4(&info))
		}
		return n, oobn, item.flags, item.src, nil
	}
	c.msgMu.Unlock()
	<-c.closeCh
	return 0, 0, 0, nil, net.ErrClosed
}

// TestServerConnUnicastBootRequestParity19285 verifies that unicast
// BOOTREQUESTs arriving on serverConn enforce the exact same security and DoS
// gates as the wildcard client socket: IP_PKTINFO non-relay ingress rejection,
// MSG_CTRUNC fail-closed, HA master gate (#2456), and rate limiting (#5670).
func TestServerConnUnicastBootRequestParity19285(t *testing.T) {
	buildChained := func(macLast byte) []byte {
		req, err := dhcpv4.New()
		if err != nil {
			t.Fatalf("dhcpv4.New: %v", err)
		}
		req.OpCode = dhcpv4.OpcodeBootRequest
		req.ClientHWAddr = net.HardwareAddr{0x02, 0, 0, 0, 0, macLast}
		req.HopCount = 1
		req.GatewayIPAddr = net.IPv4(203, 0, 113, 9)
		req.UpdateOption(dhcpv4.OptMessageType(dhcpv4.MessageTypeDiscover))
		req.UpdateOption(dhcpv4.OptGeneric(option82, downstreamOption82("ckt-u", "deadbeef")))
		return req.ToBytes()
	}

	pairFactory := func(client, server net.PacketConn) packetConnFactory {
		var mu sync.Mutex
		n := 0
		return func(context.Context, string, bool, bool, *net.UDPAddr) (net.PacketConn, error) {
			mu.Lock()
			defer mu.Unlock()
			n++
			if n == 1 {
				return client, nil
			}
			return server, nil
		}
	}

	t.Run("non-relay-ifindex-and-ctrunc-fail-closed", func(t *testing.T) {
		client := newFakeConn()
		src := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 9), Port: relayPort}
		server := newFakeMsgConn(
			// Arrived on non-relay interface 999 (e.g. WAN) -> reject.
			fakeMsgItem{data: buildChained(1), src: src, ifindex: 999},
			// Arrived on relay interface 100, but MSG_CTRUNC set -> fail closed.
			fakeMsgItem{data: buildChained(2), src: src, ifindex: 100, flags: unix.MSG_CTRUNC},
		)
		m := testManager(pairFactory(client, server))
		if err := m.Apply(context.Background(), trustedSingleInterfaceConfig()); err != nil {
			t.Fatalf("Apply: %v", err)
		}
		defer m.Stop()

		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if server.readCalls.Load() >= 3 {
				break
			}
			time.Sleep(time.Millisecond)
		}
		if server.writeCount() != 0 {
			t.Fatalf("rejected unicast BOOTREQUESTs were relayed: %d write(s)", server.writeCount())
		}
		st := m.Stats()
		if len(st) != 1 || st[0].RepliesDroppedUnknownServer != 2 {
			t.Fatalf("stats = %+v, want RepliesDroppedUnknownServer=2", st)
		}
	})

	t.Run("ha-backup-gate-enforced", func(t *testing.T) {
		client := newFakeConn()
		src := &net.UDPAddr{IP: net.IPv4(10, 0, 0, 2), Port: relayPort}
		server := newFakeMsgConn(
			fakeMsgItem{data: buildChained(3), src: src, ifindex: 100},
		)
		m := testManager(pairFactory(client, server))
		m.SetMasterGate(func(string) bool { return false })
		if err := m.Apply(context.Background(), trustedSingleInterfaceConfig()); err != nil {
			t.Fatalf("Apply: %v", err)
		}
		defer m.Stop()

		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if server.readCalls.Load() >= 2 {
				break
			}
			time.Sleep(time.Millisecond)
		}
		if server.writeCount() != 0 {
			t.Fatalf("BACKUP node relayed unicast BOOTREQUEST: %d write(s)", server.writeCount())
		}
		st := m.Stats()
		if len(st) != 1 || st[0].RequestsDroppedBackup != 1 {
			t.Fatalf("stats = %+v, want RequestsDroppedBackup=1", st)
		}
	})

	t.Run("rate-limit-enforced", func(t *testing.T) {
		cfg := trustedSingleInterfaceConfig()
		cfg.Groups["g"].MaximumPacketRate = 1 // burst = 2
		src := &net.UDPAddr{IP: net.IPv4(10, 0, 0, 2), Port: relayPort}
		// Send 4 chained requests at frozen clock: burst=2 admits 2, drops 2.
		items := make([]fakeMsgItem, 4)
		for i := range items {
			items[i] = fakeMsgItem{data: buildChained(byte(10 + i)), src: src, ifindex: 100}
		}
		client := newFakeConn()
		server := newFakeMsgConn(items...)
		m := testManager(pairFactory(client, server))
		frozen := time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC)
		m.now = func() time.Time { return frozen }
		if err := m.Apply(context.Background(), cfg); err != nil {
			t.Fatalf("Apply: %v", err)
		}
		defer m.Stop()

		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if server.readCalls.Load() >= 5 {
				break
			}
			time.Sleep(time.Millisecond)
		}
		if got := server.writeCount(); got != 2 {
			t.Fatalf("rate-limited writes = %d, want 2", got)
		}
		st := m.Stats()
		if len(st) != 1 || st[0].RequestsDroppedRateLimit != 2 {
			t.Fatalf("stats = %+v, want RequestsDroppedRateLimit=2", st)
		}
	})

	t.Run("cross-interface-ha-asymmetry", func(t *testing.T) {
		// Interface A (ge-0-0-0, ifindex 100) is BACKUP; interface B
		// (ge-0-0-1, ifindex 200) is MASTER. A unicast BOOTREQUEST arriving on
		// B's serverConn with IP_PKTINFO ifindex 100 must dispatch to A and be
		// dropped by A's BACKUP gate (not relayed via B).
		clientA, serverA := newFakeConn(), newFakeMsgConn()
		src := &net.UDPAddr{IP: net.IPv4(10, 0, 0, 2), Port: relayPort}
		clientB := newFakeConn()
		serverB := newFakeMsgConn(fakeMsgItem{data: buildChained(21), src: src, ifindex: 100})

		var mu sync.Mutex
		conns := map[string][2]net.PacketConn{
			"ge-0-0-0": {clientA, serverA},
			"ge-0-0-1": {clientB, serverB},
		}
		factory := func(_ context.Context, ifaceName string, _, _ bool, bindAddr *net.UDPAddr) (net.PacketConn, error) {
			mu.Lock()
			defer mu.Unlock()
			if ifaceName != "" {
				return conns[ifaceName][0], nil
			}
			if bindAddr.IP.Equal(net.IPv4(10, 0, 1, 1)) {
				return conns["ge-0-0-0"][1], nil
			}
			return conns["ge-0-0-1"][1], nil
		}
		m := testManager(factory)
		m.resolveGIAddr = func(ifaceName string) (net.IP, error) {
			if ifaceName == "ge-0-0-0" {
				return net.IPv4(10, 0, 1, 1), nil
			}
			return net.IPv4(10, 0, 2, 1), nil
		}
		m.resolveIfindex = func(ifaceName string) (int, error) {
			if ifaceName == "ge-0-0-0" {
				return 100, nil
			}
			return 200, nil
		}
		m.SetMasterGate(func(ifaceName string) bool { return ifaceName == "ge-0-0-1" })
		// Start ge-0-0-0 first and wait until ifindex 100 is registered before
		// starting ge-0-0-1 (whose serverB is pre-seeded with an ifindex-100
		// packet), eliminating startup-ordering races.
		cfgA := &config.DHCPRelayConfig{
			ServerGroups: map[string]*config.DHCPRelayServerGroup{
				"sg": {Name: "sg", Servers: []string{"192.0.2.1"}},
			},
			Groups: map[string]*config.DHCPRelayGroup{
				"g": {
					Name:              "g",
					Interfaces:        []string{"ge-0-0-0"},
					ActiveServerGroup: "sg",
					TrustOption82:     true,
				},
			},
		}
		if err := m.Apply(context.Background(), cfgA); err != nil {
			t.Fatalf("Apply cfgA: %v", err)
		}
		defer m.Stop()

		regDeadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(regDeadline) {
			m.mu.Lock()
			ready := m.sessionsByIfindex[100] != nil
			m.mu.Unlock()
			if ready {
				break
			}
			time.Sleep(time.Millisecond)
		}
		m.mu.Lock()
		ready := m.sessionsByIfindex[100] != nil
		m.mu.Unlock()
		if !ready {
			t.Fatal("ge-0-0-0 did not register ifindex 100 before starting ge-0-0-1")
		}

		cfgAB := &config.DHCPRelayConfig{
			ServerGroups: map[string]*config.DHCPRelayServerGroup{
				"sg": {Name: "sg", Servers: []string{"192.0.2.1"}},
			},
			Groups: map[string]*config.DHCPRelayGroup{
				"g": {
					Name:              "g",
					Interfaces:        []string{"ge-0-0-0", "ge-0-0-1"},
					ActiveServerGroup: "sg",
					TrustOption82:     true,
				},
			},
		}
		if err := m.Apply(context.Background(), cfgAB); err != nil {
			t.Fatalf("Apply cfgAB: %v", err)
		}

		waitRelayStat19285(t, m, "ge-0-0-0", func(s RelayStats) bool { return s.RequestsDroppedBackup == 1 })
		if serverA.writeCount() != 0 || serverB.writeCount() != 0 {
			t.Fatalf("BACKUP-gated cross-interface request was relayed: A=%d B=%d",
				serverA.writeCount(), serverB.writeCount())
		}
		stB := waitRelayStat19285(t, m, "ge-0-0-1", func(s RelayStats) bool { return true })
		if stB.RepliesDroppedUnknownServer != 0 || stB.RequestsRelayed != 0 {
			t.Fatalf("ge-0-0-1 unexpected stats = %+v", stB)
		}
	})

	t.Run("cross-session-teardown-quiescence", func(t *testing.T) {
		// Deterministic quiescence proof: an external caller enters
		// procA.process via m.dispatchUnicastRequest and pauses inside
		// shouldRelay while Apply stops/replaces A. Apply must NOT finish
		// stopping A until procA.process releases procA.mu, and once released
		// after sctx cancel the pre-insertPending check must prevent mutating
		// pending or counters on the stopped session.
		clientA1, serverA1 := newFakeConn(), newFakeConn()
		clientA2, serverA2 := newFakeConn(), newFakeConn()
		var facMu sync.Mutex
		calls := 0
		factory := func(context.Context, string, bool, bool, *net.UDPAddr) (net.PacketConn, error) {
			facMu.Lock()
			defer facMu.Unlock()
			calls++
			switch calls {
			case 1:
				return clientA1, nil
			case 2:
				return serverA1, nil
			case 3:
				return clientA2, nil
			default:
				return serverA2, nil
			}
		}
		m := testManager(factory)
		inGate := make(chan struct{})
		releaseGate := make(chan struct{})
		var gateOnce sync.Once
		m.SetMasterGate(func(string) bool {
			gateOnce.Do(func() {
				close(inGate)
				<-releaseGate
			})
			return true
		})

		cfg1 := trustedSingleInterfaceConfig()
		if err := m.Apply(context.Background(), cfg1); err != nil {
			t.Fatalf("Apply cfg1: %v", err)
		}
		defer m.Stop()

		// Wait until session A1 registers ifindex 100.
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			m.mu.Lock()
			ok := m.sessionsByIfindex[100] != nil
			m.mu.Unlock()
			if ok {
				break
			}
			time.Sleep(time.Millisecond)
		}
		m.mu.Lock()
		oldIR := m.relays["ge-0-0-0"]
		m.mu.Unlock()

		// Simulate session B dispatching a unicast BOOTREQUEST to A1's ifindex.
		src := &net.UDPAddr{IP: net.IPv4(10, 0, 0, 2), Port: relayPort}
		dispatchDone := make(chan struct{})
		go func() {
			defer close(dispatchDone)
			m.dispatchUnicastRequest(100, buildChained(31), src)
		}()
		<-inGate

		// Trigger a spec-change restart of A while dispatch holds procA1.mu.
		cfg2 := trustedSingleInterfaceConfig()
		cfg2.Groups["g"].AlwaysBroadcast = true
		applyDone := make(chan error, 1)
		go func() {
			applyDone <- m.Apply(context.Background(), cfg2)
		}()

		// Wait until A1's session ctx is cancelled (oldIR.cancel() ran in Phase 2),
		// confirming Apply is blocked waiting for procA1.drain() before Phase 2.5.
		select {
		case err := <-applyDone:
			t.Fatalf("Apply completed while external procA1.process still held mu (err=%v)", err)
		case <-time.After(30 * time.Millisecond):
		}

		// Release the external caller; it must observe p.ctx.Err() != nil before
		// insertPending/WriteTo and let Apply finish cleanly.
		close(releaseGate)
		<-dispatchDone
		if err := <-applyDone; err != nil {
			t.Fatalf("Apply cfg2: %v", err)
		}
		if serverA1.writeCount() != 0 {
			t.Fatalf("cancelled session A1 wrote %d packet(s) to closed serverConn", serverA1.writeCount())
		}
		if oldIR.requestsRelayed.Load() != 0 {
			t.Fatalf("cancelled session A1 requestsRelayed = %d, want 0", oldIR.requestsRelayed.Load())
		}
		if oldIR.pending.occupancy() != 0 {
			t.Fatalf("cancelled session A1 pending occupancy = %d, want 0", oldIR.pending.occupancy())
		}
	})
}

// TestRealSocketChainedUnicastGiaddr19285Netns proves the #19285 fix against
// real Linux kernel UDP demux (__udp4_lib_lookup), real defaultPacketConnFactory
// sockets, real IP_PKTINFO control messages, and real veth links across
// isolated peer namespaces:
//
//  1. Kernel lookup proof: binding 0.0.0.0:67 (SO_BINDTODEVICE=veth-down) and
//     10.10.0.1:67 (ifaceName="") delivers a unicast BOOTREQUEST to serverConn
//     with IP_PKTINFO.ipi_ifindex == veth-down.Index, never conn.
//  2. Trusted chained unicast to own giaddr:67 (veth-down, trust-option-82=true)
//     is forwarded upstream with giaddr and Option 82 preserved and hops+1.
//  3. Unlisted-source BOOTREPLY on the same veth to giaddr:67 is still dropped
//     as RepliesDroppedUnknownServer.
//  4. Spoofed BOOTREQUEST arriving on non-relay WAN interface (veth-wan) to
//     giaddr:67 is rejected (both unlisted source and configured server source).
//  5. Unicast forged-giaddr BOOTREQUEST on untrusted veth-lan (trust-option-82=
//     false) is reset per #5414 (giaddr overwritten, Option 82 replaced,
//     RequestsUntrustedGiaddrReset incremented).
//  6. Cross-interface unicast: downstream relay on trusted veth-down unicasting
//     a chained BOOTREQUEST to untrusted veth-lan's giaddr:67 (10.20.0.1:67) is
//     dispatched by IP_PKTINFO ingress ifindex to veth-down (trusted) and
//     forwarded with giaddr/Option 82 preserved.
//  7. Legitimate upstream server BOOTREPLY to giaddr:67 is still delivered
//     end-to-end to the client.
func TestRealSocketChainedUnicastGiaddr19285Netns(t *testing.T) {
	if os.Getenv(netnsChildEnv19285) == "1" {
		runRealSocketChainedUnicastChild19285(t)
		return
	}
	cmd := testguard.ReexecCommand(t, "unshare", append(testguard.UnshareFlags("-rn"), os.Args[0],
		"-test.run", "^TestRealSocketChainedUnicastGiaddr19285Netns$", "-test.count=1", "-test.v")...)
	cmd.Env = append(os.Environ(), netnsChildEnv19285+"=1")
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "NETNS-CHILD-PASSED-19285") {
		t.Fatalf("netns child failed (%v):\n%s", err, out)
	}
}

func createPeerNetns19285(t *testing.T) netns.NsHandle {
	t.Helper()
	lock, err := testguard.LockThreadNetns()
	if err != nil {
		t.Fatalf("LockThreadNetns: %v", err)
	}
	ns, err := netns.New()
	relErr := lock.Release()
	if err != nil {
		t.Fatalf("netns.New: %v (release=%v)", err, relErr)
	}
	if relErr != nil {
		_ = ns.Close()
		t.Fatalf("Release after netns.New: %v", relErr)
	}
	t.Cleanup(func() { _ = ns.Close() })
	return ns
}

func setupVethPair19285(t *testing.T, routerIf, peerIf, routerCIDR string,
	peerNS netns.NsHandle, peerCIDRs []string, peerRoutes []string) int {
	t.Helper()
	veth := &netlink.Veth{
		LinkAttrs: netlink.LinkAttrs{Name: routerIf},
		PeerName:  peerIf,
	}
	if err := netlink.LinkAdd(veth); err != nil {
		t.Fatalf("LinkAdd(%s/%s): %v", routerIf, peerIf, err)
	}
	rLink, err := netlink.LinkByName(routerIf)
	if err != nil {
		t.Fatalf("LinkByName(%s): %v", routerIf, err)
	}
	pLink, err := netlink.LinkByName(peerIf)
	if err != nil {
		t.Fatalf("LinkByName(%s): %v", peerIf, err)
	}
	if err := netlink.LinkSetNsFd(pLink, int(peerNS)); err != nil {
		t.Fatalf("LinkSetNsFd(%s): %v", peerIf, err)
	}
	rAddr, err := netlink.ParseAddr(routerCIDR)
	if err != nil {
		t.Fatalf("ParseAddr(%s): %v", routerCIDR, err)
	}
	if err := netlink.AddrAdd(rLink, rAddr); err != nil {
		t.Fatalf("AddrAdd(%s, %s): %v", routerIf, routerCIDR, err)
	}
	if err := netlink.LinkSetUp(rLink); err != nil {
		t.Fatalf("LinkSetUp(%s): %v", routerIf, err)
	}
	if err := testguard.InNetns(peerNS, func() error {
		pl, err := netlink.LinkByName(peerIf)
		if err != nil {
			return fmt.Errorf("peer LinkByName(%s): %w", peerIf, err)
		}
		for _, cidr := range peerCIDRs {
			pa, err := netlink.ParseAddr(cidr)
			if err != nil {
				return fmt.Errorf("peer ParseAddr(%s): %w", cidr, err)
			}
			if err := netlink.AddrAdd(pl, pa); err != nil {
				return fmt.Errorf("peer AddrAdd(%s): %w", cidr, err)
			}
		}
		if err := netlink.LinkSetUp(pl); err != nil {
			return fmt.Errorf("peer LinkSetUp(%s): %w", peerIf, err)
		}
		for _, spec := range peerRoutes {
			parts := strings.Split(spec, " via ")
			if len(parts) != 2 {
				return fmt.Errorf("bad route spec %q", spec)
			}
			_, dst, err := net.ParseCIDR(parts[0])
			if err != nil {
				return fmt.Errorf("ParseCIDR(%s): %w", parts[0], err)
			}
			gw := net.ParseIP(parts[1])
			if err := netlink.RouteAdd(&netlink.Route{
				LinkIndex: pl.Attrs().Index,
				Dst:       dst,
				Gw:        gw,
			}); err != nil {
				return fmt.Errorf("RouteAdd(%s): %w", spec, err)
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("configure peer %s: %v", peerIf, err)
	}
	return rLink.Attrs().Index
}

func sendUDPFromNetns19285(t *testing.T, ns netns.NsHandle, srcIP string, dstIP string, dstPort int, payload []byte) {
	t.Helper()
	err := testguard.InNetns(ns, func() error {
		conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(srcIP), Port: 0})
		if err != nil {
			return fmt.Errorf("ListenUDP(%s): %w", srcIP, err)
		}
		defer conn.Close()
		_, err = conn.WriteToUDP(payload, &net.UDPAddr{IP: net.ParseIP(dstIP), Port: dstPort})
		return err
	})
	if err != nil {
		t.Fatalf("sendUDPFromNetns(%s -> %s:%d): %v", srcIP, dstIP, dstPort, err)
	}
}

func waitRelayStat19285(t *testing.T, m *Manager, iface string, pred func(RelayStats) bool) RelayStats {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	var last RelayStats
	for time.Now().Before(deadline) {
		for _, s := range m.Stats() {
			if s.Interface == iface && s.Family == "" {
				last = s
				if pred(s) {
					return s
				}
			}
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s stat predicate; last=%+v", iface, last)
	return last
}

func readServerPkt19285(t *testing.T, conn *net.UDPConn, timeout time.Duration) *dhcpv4.DHCPv4 {
	t.Helper()
	buf := make([]byte, readBufSize)
	if err := conn.SetReadDeadline(time.Now().Add(timeout)); err != nil {
		t.Fatalf("SetReadDeadline: %v", err)
	}
	n, _, err := conn.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("upstream server did not receive relayed packet: %v", err)
	}
	pkt, err := dhcpv4.FromBytes(buf[:n])
	if err != nil {
		t.Fatalf("parse relayed packet: %v", err)
	}
	return pkt
}

func assertNoServerPkt19285(t *testing.T, conn *net.UDPConn, wait time.Duration) {
	t.Helper()
	buf := make([]byte, readBufSize)
	if err := conn.SetReadDeadline(time.Now().Add(wait)); err != nil {
		t.Fatalf("SetReadDeadline: %v", err)
	}
	n, src, err := conn.ReadFromUDP(buf)
	if err == nil {
		t.Fatalf("unexpected packet (%d bytes from %v) reached upstream server", n, src)
	}
	if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
		t.Fatalf("unexpected read error while asserting silence: %v", err)
	}
}

func runRealSocketChainedUnicastChild19285(t *testing.T) {
	// Bring up router loopback and enable IPv4 forwarding just in case, though
	// local delivery to interface IPs works regardless.
	if lo, err := netlink.LinkByName("lo"); err == nil {
		_ = netlink.LinkSetUp(lo)
	}

	downNS := createPeerNetns19285(t)
	lanNS := createPeerNetns19285(t)
	wanNS := createPeerNetns19285(t)

	downIfIdx := setupVethPair19285(t, "veth-down", "veth-down-p", "10.10.0.1/24",
		downNS, []string{"10.10.0.2/24"}, []string{"10.20.0.0/24 via 10.10.0.1"})
	lanIfIdx := setupVethPair19285(t, "veth-lan", "veth-lan-p", "10.20.0.1/24",
		lanNS, []string{"10.20.0.2/24"}, []string{"10.10.0.0/24 via 10.20.0.1"})
	_ = setupVethPair19285(t, "veth-wan", "veth-wan-p", "192.0.2.2/24",
		wanNS, []string{"192.0.2.1/24", "192.0.2.99/24"},
		[]string{"10.10.0.0/24 via 192.0.2.2", "10.20.0.0/24 via 192.0.2.2"})

	// 1. Kernel UDP demux proof: open both defaultPacketConnFactory sockets on
	// veth-down and prove a unicast BOOTREQUEST to giaddr:67 lands on
	// serverConn with IP_PKTINFO.ipi_ifindex == downIfIdx, never conn.
	{
		clientSock, err := defaultPacketConnFactory(context.Background(), "veth-down", true, true,
			&net.UDPAddr{IP: net.IPv4zero, Port: relayPort})
		if err != nil {
			t.Fatalf("open client sock: %v", err)
		}
		serverSock, err := defaultPacketConnFactory(context.Background(), "", true, false,
			&net.UDPAddr{IP: net.IPv4(10, 10, 0, 1), Port: relayPort})
		if err != nil {
			clientSock.Close()
			t.Fatalf("open server sock: %v", err)
		}
		probe, err := dhcpv4.New()
		if err != nil {
			t.Fatalf("dhcpv4.New: %v", err)
		}
		probe.OpCode = dhcpv4.OpcodeBootRequest
		probe.GatewayIPAddr = net.IPv4(203, 0, 113, 9)
		sendUDPFromNetns19285(t, downNS, "10.10.0.2", "10.10.0.1", relayPort, probe.ToBytes())

		msgR, ok := serverSock.(udpMsgReader)
		if !ok {
			t.Fatalf("serverSock (%T) does not implement udpMsgReader", serverSock)
		}
		_ = serverSock.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, readBufSize)
		oob := make([]byte, ipv4PktInfoOOBSize)
		n, oobn, flags, src, err := msgR.ReadMsgUDP(buf, oob)
		if err != nil {
			t.Fatalf("serverSock.ReadMsgUDP did not capture unicast to giaddr:67: %v", err)
		}
		if n == 0 || buf[0] != byte(dhcpv4.OpcodeBootRequest) {
			t.Fatalf("serverSock captured unexpected payload: n=%d op=%d", n, buf[0])
		}
		if isMsgControlTruncated(flags) {
			t.Fatalf("serverSock.ReadMsgUDP returned MSG_CTRUNC")
		}
		if gotIdx := parseIPv4PktInfoIfindex(oob[:oobn]); gotIdx != downIfIdx {
			t.Fatalf("IP_PKTINFO ipi_ifindex = %d, want veth-down ifindex %d (src=%v)", gotIdx, downIfIdx, src)
		}
		// Wildcard client socket must NOT have received it (timeout expected).
		_ = clientSock.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
		if n2, _, err2 := clientSock.ReadFrom(buf); err2 == nil {
			t.Fatalf("wildcard clientSock unexpectedly received %d bytes for giaddr:67 unicast", n2)
		} else if ne, ok := err2.(net.Error); !ok || !ne.Timeout() {
			t.Fatalf("wildcard clientSock unexpected non-timeout read error: %v", err2)
		}
		_ = clientSock.Close()
		_ = serverSock.Close()
	}

	// Open the real upstream DHCP server UDP socket on 192.0.2.1:67 inside wanNS.
	var upstreamSrv *net.UDPConn
	if err := testguard.InNetns(wanNS, func() error {
		var err error
		upstreamSrv, err = net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: relayPort})
		return err
	}); err != nil {
		t.Fatalf("listen upstream server in wanNS: %v", err)
	}
	defer upstreamSrv.Close()

	// Start the real Manager with production defaultPacketConnFactory,
	// defaultIfaceResolver, and defaultIfindexResolver.
	m := NewManager()
	cfg := &config.DHCPRelayConfig{
		ServerGroups: map[string]*config.DHCPRelayServerGroup{
			"sg": {Name: "sg", Servers: []string{"192.0.2.1"}},
		},
		Groups: map[string]*config.DHCPRelayGroup{
			"trusted": {
				Name:              "trusted",
				Interfaces:        []string{"veth-down"},
				ActiveServerGroup: "sg",
				TrustOption82:     true,
			},
			"untrusted": {
				Name:              "untrusted",
				Interfaces:        []string{"veth-lan"},
				ActiveServerGroup: "sg",
				TrustOption82:     false,
				AlwaysBroadcast:   true,
			},
		},
	}
	if err := m.Apply(context.Background(), cfg); err != nil {
		t.Fatalf("Manager.Apply: %v", err)
	}
	defer m.Stop()

	// Wait until both real sessions have bound their sockets and registered
	// their ifindexes.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		m.mu.Lock()
		ready := m.sessionsByIfindex[downIfIdx] != nil && m.sessionsByIfindex[lanIfIdx] != nil
		m.mu.Unlock()
		if ready {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	m.mu.Lock()
	ready := m.sessionsByIfindex[downIfIdx] != nil && m.sessionsByIfindex[lanIfIdx] != nil
	m.mu.Unlock()
	if !ready {
		t.Fatalf("relay sessions did not register ifindexes %d and %d in time", downIfIdx, lanIfIdx)
	}

	// 2. Trusted downstream relay unicasts chained BOOTREQUEST to veth-down's
	// giaddr:67 (10.10.0.1:67). Must be forwarded upstream with giaddr &
	// Option 82 preserved and hops incremented (1 -> 2).
	downOpt82 := downstreamOption82("down-ckt-42", "aabbccddeeff")
	chainedReq, err := dhcpv4.New()
	if err != nil {
		t.Fatalf("dhcpv4.New: %v", err)
	}
	chainedReq.OpCode = dhcpv4.OpcodeBootRequest
	chainedReq.ClientHWAddr = net.HardwareAddr{0x02, 0, 0, 0, 0x19, 0x01}
	chainedReq.HopCount = 1
	chainedReq.GatewayIPAddr = net.IPv4(203, 0, 113, 9)
	chainedReq.UpdateOption(dhcpv4.OptMessageType(dhcpv4.MessageTypeDiscover))
	chainedReq.UpdateOption(dhcpv4.OptGeneric(option82, downOpt82))

	sendUDPFromNetns19285(t, downNS, "10.10.0.2", "10.10.0.1", relayPort, chainedReq.ToBytes())
	relayed := readServerPkt19285(t, upstreamSrv, 2*time.Second)
	if !relayed.GatewayIPAddr.Equal(net.IPv4(203, 0, 113, 9)) {
		t.Fatalf("chained giaddr = %v, want 203.0.113.9 preserved", relayed.GatewayIPAddr)
	}
	if !bytes.Equal(relayed.Options.Get(option82), downOpt82) {
		t.Fatalf("chained Option 82 = %x, want %x preserved", relayed.Options.Get(option82), downOpt82)
	}
	if relayed.HopCount != 2 {
		t.Fatalf("chained HopCount = %d, want 2", relayed.HopCount)
	}
	stDown := waitRelayStat19285(t, m, "veth-down", func(s RelayStats) bool { return s.RequestsRelayed == 1 })
	if stDown.RepliesDroppedUnknownServer != 0 {
		t.Fatalf("veth-down RepliesDroppedUnknownServer = %d, want 0", stDown.RepliesDroppedUnknownServer)
	}

	// 3. Unlisted-source BOOTREPLY on the SAME veth to giaddr:67 MUST still be
	// dropped as RepliesDroppedUnknownServer (#4163/#2888 preserved).
	rogueReply, err := dhcpv4.New()
	if err != nil {
		t.Fatalf("dhcpv4.New: %v", err)
	}
	rogueReply.OpCode = dhcpv4.OpcodeBootReply
	rogueReply.ClientHWAddr = chainedReq.ClientHWAddr
	rogueReply.TransactionID = chainedReq.TransactionID
	rogueReply.YourIPAddr = net.IPv4(203, 0, 113, 50)
	rogueReply.GatewayIPAddr = net.IPv4(10, 10, 0, 1)
	rogueReply.UpdateOption(dhcpv4.OptMessageType(dhcpv4.MessageTypeOffer))

	sendUDPFromNetns19285(t, downNS, "10.10.0.2", "10.10.0.1", relayPort, rogueReply.ToBytes())
	stDown = waitRelayStat19285(t, m, "veth-down", func(s RelayStats) bool { return s.RepliesDroppedUnknownServer == 1 })
	if stDown.RepliesForwarded != 0 {
		t.Fatalf("unlisted BOOTREPLY was forwarded: RepliesForwarded=%d", stDown.RepliesForwarded)
	}

	// 4. Spoofed BOOTREQUEST arriving from WAN (non-relay veth-wan) to
	// veth-down's giaddr:67 MUST be rejected!
	spoofReq, err := dhcpv4.New()
	if err != nil {
		t.Fatalf("dhcpv4.New: %v", err)
	}
	spoofReq.OpCode = dhcpv4.OpcodeBootRequest
	spoofReq.ClientHWAddr = net.HardwareAddr{0x02, 0, 0, 0, 0x19, 0x02}
	spoofReq.HopCount = 1
	spoofReq.GatewayIPAddr = net.IPv4(198, 51, 100, 7)
	spoofReq.UpdateOption(dhcpv4.OptMessageType(dhcpv4.MessageTypeDiscover))
	spoofReq.UpdateOption(dhcpv4.OptGeneric(option82, downstreamOption82("wan-spoof", "cafebabe")))

	sendUDPFromNetns19285(t, wanNS, "192.0.2.99", "10.10.0.1", relayPort, spoofReq.ToBytes())
	stDown = waitRelayStat19285(t, m, "veth-down", func(s RelayStats) bool { return s.RepliesDroppedUnknownServer == 2 })
	if stDown.RequestsRelayed != 1 {
		t.Fatalf("WAN spoofed BOOTREQUEST incremented RequestsRelayed to %d", stDown.RequestsRelayed)
	}
	// Also test a BOOTREQUEST from the configured server IP 192.0.2.1 on veth-wan.
	if _, err := upstreamSrv.WriteToUDP(spoofReq.ToBytes(), &net.UDPAddr{IP: net.IPv4(10, 10, 0, 1), Port: relayPort}); err != nil {
		t.Fatalf("send spoof BOOTREQUEST from configured server IP: %v", err)
	}
	assertNoServerPkt19285(t, upstreamSrv, 150*time.Millisecond)

	// 5. Unicast forged-giaddr BOOTREQUEST on UNTRUSTED veth-lan to its own
	// giaddr:67 (10.20.0.1:67) MUST be reset per #5414 (RFC 3046 §2.1).
	forgedReq, err := dhcpv4.New()
	if err != nil {
		t.Fatalf("dhcpv4.New: %v", err)
	}
	forgedReq.OpCode = dhcpv4.OpcodeBootRequest
	forgedReq.ClientHWAddr = net.HardwareAddr{0x02, 0, 0, 0, 0x19, 0x03}
	forgedReq.HopCount = 0
	forgedReq.GatewayIPAddr = net.IPv4(203, 0, 113, 77)
	forgedReq.UpdateOption(dhcpv4.OptMessageType(dhcpv4.MessageTypeDiscover))
	forgedReq.UpdateOption(dhcpv4.OptGeneric(option82, downstreamOption82("forged-ckt", "deadbeef")))

	sendUDPFromNetns19285(t, lanNS, "10.20.0.2", "10.20.0.1", relayPort, forgedReq.ToBytes())
	relayedUntrusted := readServerPkt19285(t, upstreamSrv, 2*time.Second)
	if !relayedUntrusted.GatewayIPAddr.Equal(net.IPv4(10, 20, 0, 1)) {
		t.Fatalf("untrusted unicast giaddr = %v, want 10.20.0.1 (overwritten per #5414)", relayedUntrusted.GatewayIPAddr)
	}
	gotOpt := relayedUntrusted.Options.Get(option82)
	if len(gotOpt) < 2 || gotOpt[0] != suboption1CircuitID || string(gotOpt[2:]) != "veth-lan" {
		t.Fatalf("untrusted unicast Option 82 = %x, want circuit-id veth-lan", gotOpt)
	}
	waitRelayStat19285(t, m, "veth-lan", func(s RelayStats) bool { return s.RequestsUntrustedGiaddrReset == 1 })

	// 6. Cross-interface unicast: downstream relay on trusted veth-down
	// unicasts a chained BOOTREQUEST to ANOTHER relay interface's giaddr:67
	// (veth-lan's 10.20.0.1:67). Must be dispatched by IP_PKTINFO ingress
	// ifindex to veth-down (trusted), preserving giaddr & Option 82.
	crossOpt82 := downstreamOption82("cross-ckt-9", "112233445566")
	crossReq, err := dhcpv4.New()
	if err != nil {
		t.Fatalf("dhcpv4.New: %v", err)
	}
	crossReq.OpCode = dhcpv4.OpcodeBootRequest
	crossReq.ClientHWAddr = net.HardwareAddr{0x02, 0, 0, 0, 0x19, 0x04}
	crossReq.HopCount = 1
	crossReq.GatewayIPAddr = net.IPv4(203, 0, 113, 55)
	crossReq.UpdateOption(dhcpv4.OptMessageType(dhcpv4.MessageTypeDiscover))
	crossReq.UpdateOption(dhcpv4.OptGeneric(option82, crossOpt82))

	sendUDPFromNetns19285(t, downNS, "10.10.0.2", "10.20.0.1", relayPort, crossReq.ToBytes())
	relayedCross := readServerPkt19285(t, upstreamSrv, 2*time.Second)
	if !relayedCross.GatewayIPAddr.Equal(net.IPv4(203, 0, 113, 55)) {
		t.Fatalf("cross-interface chained giaddr = %v, want 203.0.113.55 preserved", relayedCross.GatewayIPAddr)
	}
	if !bytes.Equal(relayedCross.Options.Get(option82), crossOpt82) {
		t.Fatalf("cross-interface chained Option 82 = %x, want %x preserved", relayedCross.Options.Get(option82), crossOpt82)
	}
	if relayedCross.HopCount != 2 {
		t.Fatalf("cross-interface chained HopCount = %d, want 2", relayedCross.HopCount)
	}
	waitRelayStat19285(t, m, "veth-down", func(s RelayStats) bool { return s.RequestsRelayed == 2 })

	// 6b. Reverse cross-interface anti-escalation: an untrusted client on
	// veth-lan (trust-option-82=false) unicasts a forged-giaddr/Option-82
	// BOOTREQUEST to TRUSTED veth-down's giaddr:67 (10.10.0.1:67). Linux
	// delivers it to veth-down's serverConn with IP_PKTINFO ipi_ifindex ==
	// lanIfIdx; Manager must dispatch it to UNTRUSTED veth-lan, resetting
	// giaddr/Option 82 and incrementing veth-lan's RequestsUntrustedGiaddrReset
	// (never escalating trust to veth-down).
	revReq, err := dhcpv4.New()
	if err != nil {
		t.Fatalf("dhcpv4.New: %v", err)
	}
	revReq.OpCode = dhcpv4.OpcodeBootRequest
	revReq.ClientHWAddr = net.HardwareAddr{0x02, 0, 0, 0, 0x19, 0x06}
	revReq.HopCount = 0
	revReq.GatewayIPAddr = net.IPv4(203, 0, 113, 88)
	revReq.UpdateOption(dhcpv4.OptMessageType(dhcpv4.MessageTypeDiscover))
	revReq.UpdateOption(dhcpv4.OptGeneric(option82, downstreamOption82("escalate-ckt", "badc0ffe")))

	sendUDPFromNetns19285(t, lanNS, "10.20.0.2", "10.10.0.1", relayPort, revReq.ToBytes())
	relayedRev := readServerPkt19285(t, upstreamSrv, 2*time.Second)
	if !relayedRev.GatewayIPAddr.Equal(net.IPv4(10, 20, 0, 1)) {
		t.Fatalf("reverse cross-interface giaddr = %v, want 10.20.0.1 (untrusted veth-lan reset)", relayedRev.GatewayIPAddr)
	}
	revOpt := relayedRev.Options.Get(option82)
	if len(revOpt) < 2 || revOpt[0] != suboption1CircuitID || string(revOpt[2:]) != "veth-lan" {
		t.Fatalf("reverse cross-interface Option 82 = %x, want circuit-id veth-lan", revOpt)
	}
	waitRelayStat19285(t, m, "veth-lan", func(s RelayStats) bool { return s.RequestsUntrustedGiaddrReset == 2 })
	stDown = waitRelayStat19285(t, m, "veth-down", func(s RelayStats) bool { return true })
	if stDown.RequestsRelayed != 2 {
		t.Fatalf("veth-down RequestsRelayed = %d, want 2 (must not relay untrusted veth-lan packet)", stDown.RequestsRelayed)
	}

	// 7. Legitimate configured-server BOOTREPLY round-trip on real sockets.
	var lanClientRx *net.UDPConn
	if err := testguard.InNetns(lanNS, func() error {
		var err error
		lanClientRx, err = net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: clientPort})
		return err
	}); err != nil {
		t.Fatalf("listen client port 68 in lanNS: %v", err)
	}
	defer lanClientRx.Close()

	firstHopReq, err := dhcpv4.New()
	if err != nil {
		t.Fatalf("dhcpv4.New: %v", err)
	}
	firstHopReq.OpCode = dhcpv4.OpcodeBootRequest
	firstHopReq.ClientHWAddr = net.HardwareAddr{0x02, 0, 0, 0, 0x19, 0x05}
	firstHopReq.SetBroadcast()
	firstHopReq.UpdateOption(dhcpv4.OptMessageType(dhcpv4.MessageTypeDiscover))
	sendUDPFromNetns19285(t, lanNS, "10.20.0.2", "10.20.0.1", relayPort, firstHopReq.ToBytes())
	relayedFirstHop := readServerPkt19285(t, upstreamSrv, 2*time.Second)
	if !relayedFirstHop.GatewayIPAddr.Equal(net.IPv4(10, 20, 0, 1)) {
		t.Fatalf("first-hop giaddr = %v, want 10.20.0.1", relayedFirstHop.GatewayIPAddr)
	}

	offer, err := dhcpv4.NewReplyFromRequest(relayedFirstHop)
	if err != nil {
		t.Fatalf("NewReplyFromRequest: %v", err)
	}
	offer.YourIPAddr = net.IPv4(10, 20, 0, 50)
	offer.SetBroadcast()
	offer.UpdateOption(dhcpv4.OptMessageType(dhcpv4.MessageTypeOffer))
	if _, err := upstreamSrv.WriteToUDP(offer.ToBytes(), &net.UDPAddr{IP: net.IPv4(10, 20, 0, 1), Port: relayPort}); err != nil {
		t.Fatalf("send OFFER from upstream server: %v", err)
	}
	waitRelayStat19285(t, m, "veth-lan", func(s RelayStats) bool { return s.RepliesForwarded == 1 })
	rxBuf := make([]byte, readBufSize)
	_ = lanClientRx.SetReadDeadline(time.Now().Add(2 * time.Second))
	rxN, _, err := lanClientRx.ReadFromUDP(rxBuf)
	if err != nil {
		t.Fatalf("client in lanNS did not receive broadcast OFFER: %v", err)
	}
	rxPkt, err := dhcpv4.FromBytes(rxBuf[:rxN])
	if err != nil {
		t.Fatalf("parse received OFFER: %v", err)
	}
	if rxPkt.MessageType() != dhcpv4.MessageTypeOffer || !rxPkt.YourIPAddr.Equal(net.IPv4(10, 20, 0, 50)) {
		t.Fatalf("client received unexpected reply: type=%v yiaddr=%v", rxPkt.MessageType(), rxPkt.YourIPAddr)
	}

	fmt.Println("NETNS-CHILD-PASSED-19285")
}
