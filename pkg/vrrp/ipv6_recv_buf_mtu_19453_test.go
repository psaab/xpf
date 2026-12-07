package vrrp

import (
	"encoding/binary"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"

	"github.com/psaab/xpf/pkg/config"
)

// #19453 regression suite:
//   1. Receive buffer sizing across receiverAfPacket, parseAfPacketIPv6, and
//      receiverIPv6 so 89-VIP (1502B/1506B/1510B) and 254-VIP (4142B/4146B/4150B)
//      IPv6 VRRPv3 adverts round-trip intact without truncation.
//   2. Explicit MSG_TRUNC detection in receiverAfPacket (drop + count/warn,
//      never silently feed truncated bytes to ParseVRRPPacket).
//   3. Runtime MTU capacity gating (checkAdvertCapacityForMTU, newInstance,
//      becomeMaster fail-closed, UpdateInstances, updateInterfaceMTU,
//      sendPacketIPv6) bound behaviourally to VRRPPacket.Marshal.

func buildIPv6VRRPAdvertPayload19453(t *testing.T, vrid, prio uint8, srcIP net.IP, configuredVIPCount int) []byte {
	t.Helper()
	addrs := make([]net.IP, 0, configuredVIPCount+1)
	addrs = append(addrs, srcIP)
	for i := 0; i < configuredVIPCount; i++ {
		addrs = append(addrs, net.ParseIP(fmt.Sprintf("2001:db8::%x", i+2)))
	}
	pkt := &VRRPPacket{
		VRID:         vrid,
		Priority:     prio,
		MaxAdvertInt: 100,
		IPAddresses:  addrs,
	}
	dstIP := net.ParseIP("ff02::12")
	payload, err := pkt.Marshal(true, srcIP, dstIP)
	if err != nil {
		t.Fatalf("Marshal(%d configured VIPs): %v", configuredVIPCount, err)
	}
	return payload
}

// buildIPv6EthFrame19453 wraps a VRRPv3 IPv6 payload in an Ethernet frame with
// 0 (14B), 1 (18B, 802.1Q), or 2 (22B, QinQ 802.1ad+802.1Q) VLAN tags.
func buildIPv6EthFrame19453(t *testing.T, vrid, prio uint8, srcIP net.IP, configuredVIPCount, vlanTags int) []byte {
	t.Helper()
	payload := buildIPv6VRRPAdvertPayload19453(t, vrid, prio, srcIP, configuredVIPCount)
	dstIP := net.ParseIP("ff02::12")

	ethLen := 14 + 4*vlanTags
	frame := make([]byte, ethLen+ipv6HeaderLen+len(payload))
	copy(frame[0:6], vrrpGroupMACv6[:])
	copy(frame[6:12], []byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x01})
	switch vlanTags {
	case 0:
		binary.BigEndian.PutUint16(frame[12:14], 0x86DD)
	case 1:
		binary.BigEndian.PutUint16(frame[12:14], 0x8100)
		binary.BigEndian.PutUint16(frame[14:16], 100)
		binary.BigEndian.PutUint16(frame[16:18], 0x86DD)
	case 2:
		binary.BigEndian.PutUint16(frame[12:14], 0x88a8)
		binary.BigEndian.PutUint16(frame[14:16], 200)
		binary.BigEndian.PutUint16(frame[16:18], 0x8100)
		binary.BigEndian.PutUint16(frame[18:20], 100)
		binary.BigEndian.PutUint16(frame[20:22], 0x86DD)
	default:
		t.Fatalf("unsupported vlanTags=%d", vlanTags)
	}

	ip6 := frame[ethLen:]
	ip6[0] = 0x60 // IPv6
	binary.BigEndian.PutUint16(ip6[4:6], uint16(len(payload)))
	ip6[6] = vrrpProto // Next-Header = 112 (VRRP)
	ip6[7] = 255       // Hop Limit = 255
	copy(ip6[8:24], srcIP.To16())
	copy(ip6[24:40], dstIP.To16())
	copy(ip6[ipv6HeaderLen:], payload)
	return frame
}

func TestAdvertCapacityMTUFormulaMatchesMarshal19453(t *testing.T) {
	if maxVRRPReceiveBufSize < maxVRRPFrameIPv6 {
		t.Fatalf("maxVRRPReceiveBufSize (%d) < maxVRRPFrameIPv6 (%d)",
			maxVRRPReceiveBufSize, maxVRRPFrameIPv6)
	}
	peerLL := net.ParseIP("fe80::10")
	for _, mtu := range []int{1280, 1496, 1500, 4127, 4128, 9000} {
		cfgMax := config.MaxVRRPVirtualAddressesForMTU(true, mtu)
		rtMax := MaxConfiguredVIPsForMTU(true, mtu)
		if cfgMax != rtMax {
			t.Fatalf("mtu=%d: config max (%d) != runtime max (%d)", mtu, cfgMax, rtMax)
		}
		payload := buildIPv6VRRPAdvertPayload19453(t, 10, 200, peerLL, rtMax)
		wireIPv6Len := ipv6HeaderLen + len(payload)
		if formulaLen := config.VRRPAdvertPacketLen(true, rtMax); formulaLen != wireIPv6Len {
			t.Fatalf("mtu=%d n=%d: VRRPAdvertPacketLen=%d != real wire len %d",
				mtu, rtMax, formulaLen, wireIPv6Len)
		}
		if wireIPv6Len > mtu {
			t.Fatalf("mtu=%d: max=%d produced %dB IPv6 packet (> MTU)", mtu, rtMax, wireIPv6Len)
		}
		if rtMax < MaxConfiguredVIPs(true) {
			overPayload := buildIPv6VRRPAdvertPayload19453(t, 10, 200, peerLL, rtMax+1)
			if overLen := ipv6HeaderLen + len(overPayload); overLen <= mtu {
				t.Fatalf("mtu=%d: max+1 (%d) produced %dB IPv6 packet (<= MTU)", mtu, rtMax+1, overLen)
			}
		}
	}
}

func TestParseAfPacketIPv6LargeFrames19453(t *testing.T) {
	peerLL := net.ParseIP("fe80::20")
	cases := []struct {
		name      string
		vipCount  int
		vlanTags  int
		wantBytes int
	}{
		{"89-vips-untagged-1502B", 89, 0, 1502},
		{"89-vips-vlan-1506B", 89, 1, 1506},
		{"89-vips-qinq-1510B", 89, 2, 1510},
		{"254-vips-untagged-4142B", 254, 0, 4142},
		{"254-vips-vlan-4146B", 254, 1, 4146},
		{"254-vips-qinq-4150B", 254, 2, 4150},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			frame := buildIPv6EthFrame19453(t, 17, 180, peerLL, tc.vipCount, tc.vlanTags)
			if len(frame) != tc.wantBytes {
				t.Fatalf("frame length = %d, want %d", len(frame), tc.wantBytes)
			}
			vi := newInstance(Instance{
				Interface: "reth0",
				Family:    "inet6",
				GroupID:   17,
				Priority:  100,
			}, &net.Interface{Name: "reth0", Index: 5, MTU: 9000}, make(chan VRRPEvent, 4), nil)
			vi.setLocalIPv6(net.ParseIP("fe80::1"))

			vi.parseAfPacketIPv6(frame, len(frame), 14+4*tc.vlanTags)
			select {
			case pkt := <-vi.rxCh:
				if got := len(pkt.IPAddresses); got != tc.vipCount+1 {
					t.Fatalf("parsed %d addresses, want %d (link-local + %d VIPs)",
						got, tc.vipCount+1, tc.vipCount)
				}
				if pkt.VRID != 17 || pkt.Priority != 180 {
					t.Fatalf("parsed VRID=%d prio=%d, want 17/180", pkt.VRID, pkt.Priority)
				}
			default:
				t.Fatalf("parseAfPacketIPv6 dropped valid %d-byte frame (%d VIPs)", len(frame), tc.vipCount)
			}
		})
	}
}

func TestReceiverAfPacketLargeFramesAndMsgTrunc19453(t *testing.T) {
	peerLL := net.ParseIP("fe80::30")
	cases := []struct {
		name      string
		vipCount  int
		vlanTags  int
		wantBytes int
	}{
		{"89-vips-untagged-1502B", 89, 0, 1502},
		{"89-vips-vlan-1506B", 89, 1, 1506},
		{"254-vips-untagged-4142B", 254, 0, 4142},
		{"254-vips-vlan-4146B", 254, 1, 4146},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			frame := buildIPv6EthFrame19453(t, 23, 210, peerLL, tc.vipCount, tc.vlanTags)
			if len(frame) != tc.wantBytes {
				t.Fatalf("frame length = %d, want %d", len(frame), tc.wantBytes)
			}
			ifName := "ge-0-0-0"
			if tc.vlanTags > 0 {
				ifName = "ge-0-0-0.100"
			}
			vi := newInstance(Instance{
				Interface: ifName,
				Family:    "inet6",
				GroupID:   23,
				Priority:  100,
			}, &net.Interface{Name: ifName, Index: 7, MTU: 9000}, make(chan VRRPEvent, 4), nil)
			vi.setLocalIPv6(net.ParseIP("fe80::1"))

			var delivered atomic.Bool
			var observedBufLen atomic.Int64
			orig := afPacketRecvmsg
			t.Cleanup(func() { afPacketRecvmsg = orig })
			afPacketRecvmsg = func(_ int, p, _ []byte, _ int) (int, int, int, unix.Sockaddr, error) {
				observedBufLen.Store(int64(len(p)))
				if delivered.CompareAndSwap(false, true) {
					n := copy(p, frame)
					flags := 0
					if n < len(frame) {
						flags = unix.MSG_TRUNC
					}
					return n, 0, flags, &unix.SockaddrLinklayer{Pkttype: unix.PACKET_MULTICAST}, nil
				}
				return 0, 0, 0, nil, unix.EAGAIN
			}

			done := make(chan struct{})
			go func() { vi.receiverAfPacket(); close(done) }()
			t.Cleanup(func() {
				select {
				case <-vi.stopCh:
				default:
					close(vi.stopCh)
				}
				<-done
			})

			select {
			case pkt := <-vi.rxCh:
				if got := len(pkt.IPAddresses); got != tc.vipCount+1 {
					t.Fatalf("rxCh packet had %d addresses, want %d", got, tc.vipCount+1)
				}
			case <-time.After(2 * time.Second):
				t.Fatalf("receiverAfPacket timed out for %d-byte frame (buf len=%d, truncated=%d)",
					len(frame), observedBufLen.Load(), vi.rxTruncated.Load())
			}
			if got := observedBufLen.Load(); got < maxVRRPFrameIPv6 {
				t.Fatalf("receiverAfPacket buffer size = %d, want >= %d", got, maxVRRPFrameIPv6)
			}
			if got := vi.rxTruncated.Load(); got != 0 {
				t.Fatalf("rxTruncated = %d, want 0 for non-truncated frame", got)
			}
		})
	}

	t.Run("msg-trunc-refused-and-counted", func(t *testing.T) {
		// Even if the bytes in p happen to parse as a valid small VRRP packet,
		// MSG_TRUNC proves the kernel truncated the frame and receiverAfPacket
		// MUST drop it, count it, and never enqueue on rxCh.
		smallValid := buildIPv6EthFrame19453(t, 23, 210, peerLL, 1, 0)
		m, _ := newTestManagerNoNetwork()
		defer stopManagerForTest(m)
		vi := newInstance(Instance{
			Interface: "ge-0-0-0",
			Family:    "inet6",
			GroupID:   23,
			Priority:  100,
		}, &net.Interface{Name: "ge-0-0-0", Index: 7, MTU: 1500}, make(chan VRRPEvent, 4), nil)
		vi.setLocalIPv6(net.ParseIP("fe80::1"))
		m.mu.Lock()
		m.instances[instanceKey{iface: "ge-0-0-0", groupID: 23, family: "inet6"}] = vi
		m.mu.Unlock()

		var sent atomic.Bool
		orig := afPacketRecvmsg
		t.Cleanup(func() { afPacketRecvmsg = orig })
		afPacketRecvmsg = func(_ int, p, _ []byte, _ int) (int, int, int, unix.Sockaddr, error) {
			if sent.CompareAndSwap(false, true) {
				n := copy(p, smallValid)
				return n, 0, unix.MSG_TRUNC, &unix.SockaddrLinklayer{Pkttype: unix.PACKET_MULTICAST}, nil
			}
			close(vi.stopCh)
			return 0, 0, 0, nil, unix.EAGAIN
		}

		vi.receiverAfPacket()

		select {
		case pkt := <-vi.rxCh:
			t.Fatalf("MSG_TRUNC frame was erroneously enqueued on rxCh: %+v", pkt)
		default:
		}
		if got := vi.rxTruncated.Load(); got != 1 {
			t.Fatalf("rxTruncated = %d, want 1", got)
		}
		stats := m.RXDropStats()
		if got := stats[vi.key()+"/truncated"]; got != 1 {
			t.Fatalf("RXDropStats[%s/truncated] = %d, want 1", vi.key(), got)
		}
	})
}

func TestReceiverIPv6LargeAdverts19453(t *testing.T) {
	peerLL := net.ParseIP("fe80::40")
	for _, tc := range []struct {
		name     string
		vipCount int
		wantLen  int
	}{
		{"89-vips-1448B-payload", 89, 1448},
		{"254-vips-4088B-payload", 254, 4088},
	} {
		t.Run(tc.name, func(t *testing.T) {
			payload := buildIPv6VRRPAdvertPayload19453(t, 31, 190, peerLL, tc.vipCount)
			if len(payload) != tc.wantLen {
				t.Fatalf("payload len = %d, want %d", len(payload), tc.wantLen)
			}
			vi := newInstance(Instance{
				Interface: "ge-0-0-0",
				Family:    "inet6",
				GroupID:   31,
				Priority:  100,
			}, &net.Interface{Name: "ge-0-0-0", Index: 9, MTU: 9000}, make(chan VRRPEvent, 4), nil)
			vi.setLocalIPv6(net.ParseIP("fe80::1"))

			var sent atomic.Bool
			var bufLen atomic.Int64
			vi.ipv6Recv = func(b []byte) (int, int, int, net.Addr, error) {
				bufLen.Store(int64(len(b)))
				if sent.CompareAndSwap(false, true) {
					n := copy(b, payload)
					return n, 9, 255, &net.IPAddr{IP: peerLL}, nil
				}
				close(vi.stopCh)
				return 0, 0, 0, nil, unix.EAGAIN
			}

			vi.receiverIPv6()

			if got := bufLen.Load(); got < maxVRRPPayloadIPv6 {
				t.Fatalf("receiverIPv6 buffer len = %d, want >= %d", got, maxVRRPPayloadIPv6)
			}
			select {
			case pkt := <-vi.rxCh:
				if got := len(pkt.IPAddresses); got != tc.vipCount+1 {
					t.Fatalf("receiverIPv6 parsed %d addresses, want %d", got, tc.vipCount+1)
				}
			default:
				t.Fatalf("receiverIPv6 dropped valid %d-byte payload (%d VIPs)", len(payload), tc.vipCount)
			}
		})
	}
}

func TestRuntimeMTUCapacityGate19453(t *testing.T) {
	// 1. Direct checkAdvertCapacityForMTU boundary checks.
	if err := checkAdvertCapacityForMTU(makeVIPs(89, true), 1500); err != nil {
		t.Fatalf("89 IPv6 VIPs on 1500 MTU must pass: %v", err)
	}
	if err := checkAdvertCapacityForMTU(makeVIPs(90, true), 1500); err == nil {
		t.Fatal("90 IPv6 VIPs on 1500 MTU must be rejected")
	}
	if err := checkAdvertCapacityForMTU(makeVIPs(254, true), 4128); err != nil {
		t.Fatalf("254 IPv6 VIPs on 4128 MTU must pass: %v", err)
	}
	if err := checkAdvertCapacityForMTU(makeVIPs(254, true), 9000); err != nil {
		t.Fatalf("254 IPv6 VIPs on 9000 MTU must pass: %v", err)
	}
	if err := checkAdvertCapacityForMTU(makeVIPs(255, true), 9000); err == nil {
		t.Fatal("255 IPv6 VIPs on 9000 MTU must be rejected")
	}

	// 2. becomeMaster fail-closed on 90 IPv6 VIPs @ 1500 MTU (0 netlink adds, no MASTER).
	t.Run("becomeMaster-refuses-90-vips-on-1500-mtu", func(t *testing.T) {
		eventCh := make(chan VRRPEvent, 8)
		vi := newInstance(Instance{
			Interface:         "xpf-19453-a0",
			Family:            "inet6",
			GroupID:           42,
			Priority:          200,
			AdvertiseInterval: 1000,
			VirtualAddresses:  makeVIPs(90, true),
		}, &net.Interface{Name: "xpf-19453-a0", Index: 10, MTU: 1500}, eventCh, nil)
		vi.setState(StateBackup)
		vi.suppressGARP.Store(true)

		var mu sync.Mutex
		addrAdds := 0
		installFakeVIPNetlink(vi)
		vi.addrAddFn = func(netlink.Link, *netlink.Addr) error {
			mu.Lock()
			addrAdds++
			mu.Unlock()
			return nil
		}

		if vi.getAdvertCapacityErr() == nil {
			t.Fatal("expected advertCapacityErr for 90 IPv6 VIPs on 1500 MTU")
		}
		if vi.becomeMaster() {
			t.Fatal("becomeMaster() = true for 90 IPv6 VIPs on 1500 MTU, want fail-closed false")
		}
		if vi.getState() == StateMaster {
			t.Fatal("state became MASTER despite MTU overflow")
		}
		mu.Lock()
		adds := addrAdds
		mu.Unlock()
		if adds != 0 {
			t.Fatalf("addrAdd called %d times on MTU-refused promotion, want 0", adds)
		}
	})

	// 3. becomeMaster admits 89 IPv6 VIPs @ 1500 MTU and 254 IPv6 VIPs @ 4128 MTU.
	for _, tc := range []struct {
		name string
		n    int
		mtu  int
	}{
		{"89-vips-1500-mtu", 89, 1500},
		{"254-vips-4128-mtu", 254, 4128},
		{"254-vips-9000-mtu", 254, 9000},
	} {
		t.Run("admits-"+tc.name, func(t *testing.T) {
			vi := newInstance(Instance{
				Interface:         "xpf-19453-ok",
				Family:            "inet6",
				GroupID:           42,
				Priority:          200,
				AdvertiseInterval: 1000,
				VirtualAddresses:  makeVIPs(tc.n, true),
			}, &net.Interface{Name: "xpf-19453-ok", Index: 11, MTU: tc.mtu}, make(chan VRRPEvent, 8), nil)
			if err := vi.getAdvertCapacityErr(); err != nil {
				t.Fatalf("unexpected advertCapacityErr for %d IPv6 VIPs on MTU %d: %v", tc.n, tc.mtu, err)
			}
		})
	}

	// 4. sendPacketIPv6 refuses to emit an advert exceeding interface MTU.
	t.Run("sendPacketIPv6-refuses-over-mtu", func(t *testing.T) {
		vi := newInstance(Instance{
			Interface: "xpf-19453-tx",
			Family:    "inet6",
			GroupID:   42,
			Priority:  200,
		}, &net.Interface{Name: "xpf-19453-tx", Index: 12, MTU: 1500}, make(chan VRRPEvent, 4), nil)
		vi.setLocalIPv6(net.ParseIP("fe80::1"))
		vi.ipv6Conn = &stubPacketConn{}
		var sentCalls int
		vi.ipv6Send = func([]byte, *ipv6.ControlMessage, net.Addr) error {
			sentCalls++
			return nil
		}

		// 89 VIPs -> 1488B IPv6 packet <= 1500 MTU -> succeeds.
		v6_89 := make([]net.IP, 89)
		for i := range v6_89 {
			v6_89[i] = net.ParseIP(fmt.Sprintf("2001:db8::%x", i+2))
		}
		if err := vi.sendPacketIPv6(&VRRPPacket{VRID: 42, Priority: 200, MaxAdvertInt: 100, IPAddresses: v6_89}); err != nil {
			t.Fatalf("sendPacketIPv6(89 VIPs @ 1500 MTU) failed: %v", err)
		}
		if sentCalls != 1 {
			t.Fatalf("sentCalls = %d, want 1", sentCalls)
		}

		// 90 VIPs -> 1504B IPv6 packet > 1500 MTU -> refused before ipv6Send.
		v6_90 := append(append([]net.IP(nil), v6_89...), net.ParseIP("2001:db8::ff00"))
		if err := vi.sendPacketIPv6(&VRRPPacket{VRID: 42, Priority: 200, MaxAdvertInt: 100, IPAddresses: v6_90}); err == nil {
			t.Fatal("sendPacketIPv6(90 VIPs @ 1500 MTU) succeeded, want MTU refusal error")
		}
		if sentCalls != 1 {
			t.Fatalf("ipv6Send was called for over-MTU advert (sentCalls=%d, want 1)", sentCalls)
		}
	})
}

func TestUpdateInstancesMTUCapacityGuards19453(t *testing.T) {
	m, rec := newTestManagerNoNetwork()
	defer stopManagerForTest(m)

	var currentMTU atomic.Int64
	currentMTU.Store(1500)
	m.resolveIface = func(name string) (*net.Interface, error) {
		return &net.Interface{Name: name, Index: 20, MTU: int(currentMTU.Load())}, nil
	}

	// Brand-new instance with 90 IPv6 VIPs on 1500 MTU is skipped; sibling with 89 is built.
	desired := []*Instance{
		{Interface: "reth0", GroupID: 101, VirtualAddresses: makeVIPs(90, true)},
		{Interface: "reth1", GroupID: 102, VirtualAddresses: makeVIPs(89, true)},
	}
	if err := m.UpdateInstances(desired); err != nil {
		t.Fatalf("UpdateInstances: %v", err)
	}
	m.mu.RLock()
	_, haveOver := m.instances[instanceKey{iface: "reth0", groupID: 101}]
	viOK := m.instances[instanceKey{iface: "reth1", groupID: 102}]
	m.mu.RUnlock()
	if haveOver {
		t.Fatal("90-VIP IPv6 instance on 1500 MTU was built; must be refused")
	}
	if viOK == nil {
		t.Fatal("89-VIP IPv6 instance on 1500 MTU must be built")
	}
	if ready, reasons := m.RGVRRPReady(1, true); ready || len(reasons) == 0 {
		t.Fatalf("RGVRRPReady(1) = (%v, %v), want not ready for refused reth0", ready, reasons)
	}
	if ready, reasons := m.RGVRRPReady(2, true); !ready {
		t.Fatalf("RGVRRPReady(2) = (%v, %v), want ready for valid reth1", ready, reasons)
	}

	// Existing MASTER on reth1 (89 VIPs @ 1500 MTU): attempting to grow to 90
	// retains the live MASTER with 89 VIPs and marks RG 2 not ready.
	viOK.setState(StateMaster)
	viOK.suppressGARP.Store(true)
	viOK.addrsFn = func() ([]net.Addr, error) { return nil, nil }
	installFakeVIPNetlink(viOK)
	viOK.addrAddFn = func(netlink.Link, *netlink.Addr) error { return nil }
	viOK.addrDelFn = func(netlink.Link, *netlink.Addr) error { return nil }

	if err := m.UpdateInstances([]*Instance{
		{Interface: "reth1", GroupID: 102, VirtualAddresses: makeVIPs(90, true)},
	}); err != nil {
		t.Fatalf("UpdateInstances over-MTU growth: %v", err)
	}
	if viOK.getState() != StateMaster || len(viOK.vipsSnapshot()) != 89 {
		t.Fatalf("retained MASTER disrupted: state=%s vips=%d", viOK.getState(), len(viOK.vipsSnapshot()))
	}
	if ready, _ := m.RGVRRPReady(2, true); ready {
		t.Fatal("RGVRRPReady(2) must be false when desired 90 VIPs exceed 1500 MTU")
	}

	// Raise MTU to 9000 -> growth to 120 VIPs succeeds in place without restarting MASTER.
	currentMTU.Store(9000)
	if err := m.UpdateInstances([]*Instance{
		{Interface: "reth1", GroupID: 102, VirtualAddresses: makeVIPs(120, true)},
	}); err != nil {
		t.Fatalf("UpdateInstances after MTU 9000: %v", err)
	}
	if viOK.getState() != StateMaster || len(viOK.vipsSnapshot()) != 120 {
		t.Fatalf("expected MASTER with 120 VIPs on MTU 9000, got state=%s vips=%d",
			viOK.getState(), len(viOK.vipsSnapshot()))
	}
	if _, _, stops := rec.snapshot(); stops != 0 {
		t.Fatalf("in-place MTU+VIP upgrade unexpectedly stopped instance (%d stops)", stops)
	}

	// Simultaneous MTU drop (9000 -> 1500) + VIP shrink (120 -> 80) deletes
	// removed VIPs first and stays MASTER cleanly with zero downtime.
	currentMTU.Store(1500)
	if err := m.UpdateInstances([]*Instance{
		{Interface: "reth1", GroupID: 102, VirtualAddresses: makeVIPs(80, true)},
	}); err != nil {
		t.Fatalf("UpdateInstances simultaneous MTU drop + VIP shrink: %v", err)
	}
	if viOK.getState() != StateMaster || len(viOK.vipsSnapshot()) != 80 {
		t.Fatalf("expected MASTER with 80 VIPs after simultaneous shrink, got state=%s vips=%d",
			viOK.getState(), len(viOK.vipsSnapshot()))
	}
	if ready, reasons := m.RGVRRPReady(2, true); !ready {
		t.Fatalf("RGVRRPReady(2) = (%v, %v), want ready after simultaneous shrink", ready, reasons)
	}

	// Grow back to 120 on MTU 9000, then drop live MTU to 1500 while 120 VIPs
	// remain configured -> MASTER demotes fail-closed to BACKUP, withdraws all
	// 120 VIPs, and emits a StateBackup event.
	currentMTU.Store(9000)
	if err := m.UpdateInstances([]*Instance{
		{Interface: "reth1", GroupID: 102, VirtualAddresses: makeVIPs(120, true)},
	}); err != nil {
		t.Fatalf("UpdateInstances regrow to 120 on MTU 9000: %v", err)
	}
	var delCalls atomic.Int64
	viOK.addrDelFn = func(netlink.Link, *netlink.Addr) error {
		delCalls.Add(1)
		return nil
	}
	for {
		select {
		case <-m.eventCh:
		default:
			goto drained
		}
	}
drained:
	currentMTU.Store(1500)
	if err := m.UpdateInstances([]*Instance{
		{Interface: "reth1", GroupID: 102, VirtualAddresses: makeVIPs(120, true)},
	}); err != nil {
		t.Fatalf("UpdateInstances after MTU drop to 1500: %v", err)
	}
	if viOK.getState() != StateBackup {
		t.Fatalf("state = %s after live MTU drop below VIP set, want BACKUP (fail-closed)", viOK.getState())
	}
	if viOK.getAdvertCapacityErr() == nil {
		t.Fatal("advertCapacityErr = nil after live MTU drop to 1500 with 120 VIPs")
	}
	if got := delCalls.Load(); got != 120 {
		t.Fatalf("addrDelFn calls = %d on fail-closed MTU demotion, want 120", got)
	}
	select {
	case evt := <-m.eventCh:
		if evt.State != StateBackup {
			t.Fatalf("demotion event state = %s, want BACKUP", evt.State)
		}
	default:
		t.Fatal("expected StateBackup event on eventCh after fail-closed MTU demotion")
	}
	if ready, _ := m.RGVRRPReady(2, true); ready {
		t.Fatal("RGVRRPReady(2) must be false when live MTU drops below VIP set")
	}

	// Transient resolveIface failure while advertCapacityErr != nil must
	// preserve RGVRRPReady(2) == false (never flip to ready).
	origResolve := m.resolveIface
	m.resolveIface = func(string) (*net.Interface, error) { return nil, fmt.Errorf("transient netlink miss") }
	if err := m.UpdateInstances([]*Instance{
		{Interface: "reth1", GroupID: 102, VirtualAddresses: makeVIPs(120, true)},
	}); err != nil {
		t.Fatalf("UpdateInstances during transient resolveIface miss: %v", err)
	}
	if ready, reasons := m.RGVRRPReady(2, true); ready || len(reasons) == 0 {
		t.Fatalf("RGVRRPReady(2) during transient resolveIface miss = (%v, %v), want false", ready, reasons)
	}
	m.resolveIface = origResolve

	// Restore MTU to 9000 -> advertCapacityErr clears, RGVRRPReady(2) recovers,
	// and stepBackup wakes on mtuStateCh to re-arm masterDownTimer cleanly.
	select {
	case <-viOK.mtuStateCh:
	default:
	}
	currentMTU.Store(9000)
	if err := m.UpdateInstances([]*Instance{
		{Interface: "reth1", GroupID: 102, VirtualAddresses: makeVIPs(120, true)},
	}); err != nil {
		t.Fatalf("UpdateInstances after MTU restore to 9000: %v", err)
	}
	if err := viOK.getAdvertCapacityErr(); err != nil {
		t.Fatalf("advertCapacityErr after MTU restore = %v, want nil", err)
	}
	if ready, reasons := m.RGVRRPReady(2, true); !ready {
		t.Fatalf("RGVRRPReady(2) after MTU restore = (%v, %v), want true", ready, reasons)
	}
	masterDown := time.NewTimer(time.Hour)
	defer masterDown.Stop()
	advert := time.NewTimer(time.Hour)
	defer advert.Stop()
	preemptHold := time.NewTimer(time.Hour)
	defer preemptHold.Stop()
	done := make(chan struct{})
	go func() {
		viOK.stepBackup(masterDown, advert, preemptHold)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("stepBackup did not wake on mtuStateCh after MTU recovery")
	}
	if !masterDown.Stop() {
		t.Fatal("masterDownTimer should be armed after MTU recovery wake")
	}
}

func TestIPv6DontFragSeamAndBestEffort19453(t *testing.T) {
	orig := v6SetDontFrag
	t.Cleanup(func() { v6SetDontFrag = orig })

	var gotFD, gotVal, calls int
	v6SetDontFrag = func(fd, val int) error {
		calls++
		gotFD, gotVal = fd, val
		return nil
	}
	applyIPv6DontFrag(42, "ge-0-0-0")
	if calls != 1 || gotFD != 42 || gotVal != 1 {
		t.Fatalf("v6SetDontFrag calls=%d fd=%d val=%d, want 1/42/1", calls, gotFD, gotVal)
	}

	// Best-effort degradation on unsupported kernel (ENOPROTOOPT) must not panic.
	v6SetDontFrag = func(fd, val int) error {
		calls++
		return unix.ENOPROTOOPT
	}
	applyIPv6DontFrag(43, "ge-0-0-0")
	if calls != 2 {
		t.Fatalf("expected second v6SetDontFrag call, got %d", calls)
	}
}

func TestUpdateVIPsMTUUnionDeleteFirstSwap19453(t *testing.T) {
	// At 1500 MTU (max 89 IPv6 VIPs): old=89 VIPs, want replaces 1 VIP with 1
	// distinct new VIP (union=90 > 89, want=89 <= 89). Must delete BEFORE add,
	// and if delete fails must skip add and retain the legal 89-VIP set.
	old89 := makeVIPs(89, true)
	want89 := append(append([]string(nil), old89[:88]...), "2001:db8::9999/64")

	t.Run("delete-precedes-add", func(t *testing.T) {
		vi := newInstance(Instance{
			Interface: "reth-swap", Family: "inet6", GroupID: 11, Priority: 200,
			VirtualAddresses: old89,
		}, &net.Interface{Name: "reth-swap", Index: 30, MTU: 1500}, make(chan VRRPEvent, 4), nil)
		vi.setState(StateMaster)
		vi.suppressGARP.Store(true)
		vi.addrsFn = func() ([]net.Addr, error) { return nil, nil }
		installFakeVIPNetlink(vi)

		var order []string
		vi.addrDelFn = func(netlink.Link, *netlink.Addr) error {
			order = append(order, "del")
			return nil
		}
		vi.addrAddFn = func(netlink.Link, *netlink.Addr) error {
			order = append(order, "add")
			return nil
		}
		if err := vi.updateVIPs(want89); err != nil {
			t.Fatalf("updateVIPs 89->89 swap on 1500 MTU failed: %v", err)
		}
		if len(order) != 2 || order[0] != "del" || order[1] != "add" {
			t.Fatalf("netlink op order = %v, want [del add] (deleteFirst for MTU union 90 > 89)", order)
		}
		if got := len(vi.vipsSnapshot()); got != 89 {
			t.Fatalf("stored VIP count = %d, want 89", got)
		}
	})

	t.Run("failed-delete-skips-add", func(t *testing.T) {
		vi := newInstance(Instance{
			Interface: "reth-swap-fail", Family: "inet6", GroupID: 12, Priority: 200,
			VirtualAddresses: old89,
		}, &net.Interface{Name: "reth-swap-fail", Index: 31, MTU: 1500}, make(chan VRRPEvent, 4), nil)
		vi.setState(StateMaster)
		vi.suppressGARP.Store(true)
		vi.addrsFn = func() ([]net.Addr, error) { return nil, nil }
		installFakeVIPNetlink(vi)

		addCalls := 0
		vi.addrDelFn = func(netlink.Link, *netlink.Addr) error {
			return fmt.Errorf("simulated del error")
		}
		vi.addrAddFn = func(netlink.Link, *netlink.Addr) error {
			addCalls++
			return nil
		}
		if err := vi.updateVIPs(want89); err == nil {
			t.Fatal("expected incomplete update error when delete fails")
		}
		if addCalls != 0 {
			t.Fatalf("addrAddFn called %d times after failed deleteFirst removal, want 0", addCalls)
		}
		if !vipsEqual(vi.vipsSnapshot(), old89) {
			t.Fatalf("stored VIPs diverged from original 89-VIP legal set (got %d)", len(vi.vipsSnapshot()))
		}
	})
}

func TestBecomeMasterVsUpdateInterfaceMTUTOCTOU19453(t *testing.T) {
	eventCh := make(chan VRRPEvent, 8)
	vi := newInstance(Instance{
		Interface: "xpf-toctou", Family: "inet6", GroupID: 55, Priority: 200,
		VirtualAddresses: makeVIPs(100, true),
	}, &net.Interface{Name: "xpf-toctou", Index: 32, MTU: 9000}, eventCh, nil)
	vi.setState(StateBackup)
	vi.suppressGARP.Store(true)
	installFakeVIPNetlink(vi)

	var addrAdds atomic.Int64
	vi.addrAddFn = func(netlink.Link, *netlink.Addr) error {
		addrAdds.Add(1)
		return nil
	}
	vi.addrDelFn = func(netlink.Link, *netlink.Addr) error { return nil }

	// Hold vipMu so becomeMaster passes its pre-lock check (MTU 9000, capErr==nil),
	// sets StateMaster, and blocks waiting for vipMu — exact TOCTOU window.
	vi.vipMu.Lock()
	promoted := make(chan bool, 1)
	go func() {
		promoted <- vi.becomeMaster()
	}()
	deadline := time.Now().Add(2 * time.Second)
	for vi.getState() != StateMaster {
		if time.Now().After(deadline) {
			vi.vipMu.Unlock()
			t.Fatal("becomeMaster never entered pre-vipMu StateMaster window")
		}
		time.Sleep(time.Millisecond)
	}
	vi.mu.Lock()
	vi.ifaceMTU = 1500
	vi.advertCapacityErr = checkAdvertCapacityForMTU(vi.cfg.VirtualAddresses, 1500)
	vi.mu.Unlock()
	vi.vipMu.Unlock()

	if <-promoted {
		t.Fatal("becomeMaster succeeded despite concurrent MTU capacity invalidation")
	}
	if addrAdds.Load() != 0 {
		t.Fatalf("addrAdd called %d times across TOCTOU window, want 0", addrAdds.Load())
	}
	if vi.getState() != StateBackup {
		t.Fatalf("state = %s after TOCTOU abort, want BACKUP", vi.getState())
	}
}

func TestStepMasterOutOfBandDemotionStopsAdverts19453(t *testing.T) {
	// Dual-stack MASTER demoted out-of-band by updateInterfaceMTU(1500):
	// stepMaster must stop advertTimer, arm masterDownTimer, and emit ZERO
	// stray IPv4 adverts even when advertTimer.C is already ready.
	vips := append([]string{"10.99.0.1/24"}, makeVIPs(100, true)...)
	vi := newInstance(Instance{
		Interface: "reth-dual", GroupID: 103, Priority: 200, AdvertiseInterval: 1000,
		VirtualAddresses: vips,
	}, &net.Interface{Name: "reth-dual", Index: 33, MTU: 9000}, make(chan VRRPEvent, 8), nil)
	vi.setState(StateMaster)
	vi.suppressGARP.Store(true)
	installFakeVIPNetlink(vi)
	vi.addrDelFn = func(netlink.Link, *netlink.Addr) error { return nil }

	origSend := sendPacketFn
	t.Cleanup(func() { sendPacketFn = origSend })
	var sends atomic.Int64
	sendPacketFn = func(*vrrpInstance, *VRRPPacket, bool) error {
		sends.Add(1)
		return nil
	}

	if err := vi.updateInterfaceMTU(1500); err == nil {
		t.Fatal("expected capacity error when MTU drops to 1500 with 100 IPv6 VIPs")
	}
	masterDown := time.NewTimer(time.Hour)
	defer masterDown.Stop()
	advert := time.NewTimer(time.Millisecond)
	time.Sleep(5 * time.Millisecond)

	vi.stepMaster(masterDown, advert)
	if sends.Load() != 0 {
		t.Fatalf("stepMaster emitted %d stray advert(s) after out-of-band demotion, want 0", sends.Load())
	}
	if advert.Stop() {
		t.Fatal("advertTimer remained active after out-of-band demotion")
	}
}

func TestUpdateVIPsEmptyDeltaMTUDropDemotesMaster19453(t *testing.T) {
	vips := makeVIPs(100, true)
	vi := newInstance(Instance{
		Interface: "reth-empty", Family: "inet6", GroupID: 14, Priority: 200,
		VirtualAddresses: vips,
	}, &net.Interface{Name: "reth-empty", Index: 34, MTU: 9000}, make(chan VRRPEvent, 8), nil)
	vi.setState(StateMaster)
	vi.suppressGARP.Store(true)
	installFakeVIPNetlink(vi)
	var delCalls atomic.Int64
	vi.addrDelFn = func(netlink.Link, *netlink.Addr) error {
		delCalls.Add(1)
		return nil
	}

	if err := vi.updateVIPsWithMTU(vips, 1500); err == nil {
		t.Fatal("updateVIPsWithMTU empty-delta with MTU drop to 1500 must return error")
	}
	if vi.getState() != StateBackup {
		t.Fatalf("state = %s after empty-delta MTU drop, want BACKUP", vi.getState())
	}
	if delCalls.Load() != 100 {
		t.Fatalf("addrDelFn calls = %d, want 100", delCalls.Load())
	}
}

func TestUpdateInstancesBlockedVIPStillAppliesScalarAndMTU19453(t *testing.T) {
	m, _ := newTestManagerNoNetwork()
	defer stopManagerForTest(m)

	var currentMTU atomic.Int64
	currentMTU.Store(9000)
	m.resolveIface = func(name string) (*net.Interface, error) {
		return &net.Interface{Name: name, Index: 35, MTU: int(currentMTU.Load())}, nil
	}

	if err := m.UpdateInstances([]*Instance{
		{Interface: "reth5", GroupID: 105, Priority: 200, VirtualAddresses: makeVIPs(100, true)},
	}); err != nil {
		t.Fatalf("initial UpdateInstances: %v", err)
	}
	m.mu.RLock()
	vi := m.instances[instanceKey{iface: "reth5", groupID: 105}]
	m.mu.RUnlock()
	vi.setState(StateMaster)
	vi.suppressGARP.Store(true)
	vi.addrsFn = func() ([]net.Addr, error) { return nil, nil }
	installFakeVIPNetlink(vi)
	var delCalls atomic.Int64
	vi.addrDelFn = func(netlink.Link, *netlink.Addr) error {
		delCalls.Add(1)
		return nil
	}

	// Simultaneously lower MTU to 1500, change Priority 200 -> 150, and request
	// 101 VIPs (blocked by MTU 1500). Scalar priority AND live MTU demotion
	// must STILL be applied rather than skipped by an early continue.
	currentMTU.Store(1500)
	if err := m.UpdateInstances([]*Instance{
		{Interface: "reth5", GroupID: 105, Priority: 150, VirtualAddresses: makeVIPs(101, true)},
	}); err != nil {
		t.Fatalf("UpdateInstances with blocked VIP + scalar + MTU drop: %v", err)
	}
	if got := vi.getPriority(); got != 150 {
		t.Fatalf("priority = %d, want 150 (scalar update must not be skipped when VIP edit is MTU-blocked)", got)
	}
	if vi.getState() != StateBackup {
		t.Fatalf("state = %s, want BACKUP (live MTU drop must still demote when VIP edit is blocked)", vi.getState())
	}
	if delCalls.Load() != 100 {
		t.Fatalf("addrDelFn calls = %d, want 100", delCalls.Load())
	}
}
