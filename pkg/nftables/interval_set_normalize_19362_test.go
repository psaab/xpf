package nftables

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"net"
	"os"
	"testing"
	"time"

	"github.com/google/nftables"
	"github.com/psaab/xpf/pkg/config"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

// #19362: anonymous interval sets MUST be normalized (sorted ascending, with
// overlapping and immediately adjacent intervals merged, and top-of-range
// intervals left open without a wrapped IntervalEnd) in userspace before
// AddSet. google/nftables Set.AutoMerge only writes opaque NFTA_SET_USERDATA
// that Linux netfilter ignores.

func TestIntervalSetNormalizationUnit19362(t *testing.T) {
	t.Run("ipv4_and_ipv6_interval_sets", func(t *testing.T) {
		for _, tc := range []struct {
			name  string
			fam   nlFamily
			addrs []string
			want  []string
		}{
			{
				name:  "nested v4 parent then child",
				fam:   famV4,
				addrs: []string{"10.0.0.0/8", "10.0.1.0/24"},
				want:  []string{"0a000000", "0b000000!end"},
			},
			{
				name:  "nested v4 child then parent",
				fam:   famV4,
				addrs: []string{"10.0.1.0/24", "10.0.0.0/8"},
				want:  []string{"0a000000", "0b000000!end"},
			},
			{
				name:  "nested v6 parent then child",
				fam:   famV6,
				addrs: []string{"2001:db8::/32", "2001:db8:1::/48"},
				want: []string{
					"20010db8000000000000000000000000",
					"20010db9000000000000000000000000!end",
				},
			},
			{
				name:  "nested v6 child then parent",
				fam:   famV6,
				addrs: []string{"2001:db8:1::/48", "2001:db8::/32"},
				want: []string{
					"20010db8000000000000000000000000",
					"20010db9000000000000000000000000!end",
				},
			},
			{
				name:  "adjacent v4 prefixes merge",
				fam:   famV4,
				addrs: []string{"10.1.0.0/16", "10.2.0.0/16"},
				want:  []string{"0a010000", "0a030000!end"},
			},
			{
				name:  "full v4 space via two adjacent halves",
				fam:   famV4,
				addrs: []string{"128.0.0.0/1", "0.0.0.0/1"},
				want:  []string{"00000000"},
			},
			{
				name:  "v4 top-of-range plus interior",
				fam:   famV4,
				addrs: []string{"128.0.0.0/1", "192.0.2.0/24"},
				want:  []string{"80000000"},
			},
			{
				name:  "v4 default route plus interior",
				fam:   famV4,
				addrs: []string{"0.0.0.0/0", "10.0.0.0/8"},
				want:  []string{"00000000"},
			},
			{
				name:  "v6 top-of-range multicast plus interior",
				fam:   famV6,
				addrs: []string{"ff00::/8", "ff02::/16"},
				want:  []string{"ff000000000000000000000000000000"},
			},
			{
				name:  "v4 top-of-range adjacent host pair",
				fam:   famV4,
				addrs: []string{"10.0.0.0/8", "255.255.255.255/32", "255.255.255.254/32"},
				want:  []string{"0a000000", "0b000000!end", "fffffffe"},
			},
			{
				name:  "v6 top-of-range adjacent host pair",
				fam:   famV6,
				addrs: []string{"2001:db8::/32", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe/128"},
				want: []string{
					"20010db8000000000000000000000000",
					"20010db9000000000000000000000000!end",
					"fffffffffffffffffffffffffffffffe",
				},
			},
			{
				name:  "unsorted reverse duplicate overlapping v4",
				fam:   famV4,
				addrs: []string{"198.51.100.0/24", "10.0.2.0/24", "10.0.1.0/24", "10.0.1.0/24", "10.0.0.0/16"},
				want:  []string{"0a000000", "0a010000!end", "c6336400", "c6336500!end"},
			},
			{
				name:  "duplicate exact hosts deduplicated without interval flag",
				fam:   famV4,
				addrs: []string{"10.0.0.1", "10.0.0.2", "10.0.0.1"},
				want:  []string{"0a000001", "0a000002"},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				got := intervalSetKeys(t, tc.fam, tc.addrs)
				if !stringSliceEqual19362(got, tc.want) {
					t.Fatalf("intervalSetKeys(%v) = %v, want %v", tc.addrs, got, tc.want)
				}
			})
		}
	})

	t.Run("port_interval_sets", func(t *testing.T) {
		for _, tc := range []struct {
			name  string
			ports []nlPort
			want  []string
		}{
			{
				name:  "ascending adjacent scalars plus range",
				ports: []nlPort{{22, 22}, {23, 23}, {1024, 2000}},
				want:  []string{"0016", "0018!end", "0400", "07d1!end"},
			},
			{
				name:  "adjacent ranges reaching 65535",
				ports: []nlPort{{1, 1023}, {1024, 65535}},
				want:  []string{"0001"},
			},
			{
				name:  "full port range plus interior",
				ports: []nlPort{{0, 65535}, {80, 80}},
				want:  []string{"0000"},
			},
			{
				name:  "top-of-range plus interior port",
				ports: []nlPort{{1024, 65535}, {8080, 8080}},
				want:  []string{"0400"},
			},
			{
				name:  "top-of-range adjacent scalars",
				ports: []nlPort{{10, 20}, {65535, 65535}, {65534, 65534}},
				want:  []string{"000a", "0015!end", "fffe"},
			},
			{
				name:  "unsorted overlapping adjacent chain",
				ports: []nlPort{{2001, 3000}, {1000, 2000}, {500, 999}, {1500, 2500}, {1000, 2000}},
				want:  []string{"01f4", "0bb9!end"},
			},
			{
				name:  "duplicate scalar ports deduplicated",
				ports: []nlPort{{22, 22}, {443, 443}, {22, 22}},
				want:  []string{"0016", "01bb"},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				got := portSetKeys(t, tc.ports)
				if !stringSliceEqual19362(got, tc.want) {
					t.Fatalf("portSetKeys(%v) = %v, want %v", tc.ports, got, tc.want)
				}
			})
		}
	})

	t.Run("defensive_guards", func(t *testing.T) {
		if got := normalizeClosedIntervals(nil); got != nil {
			t.Fatalf("normalizeClosedIntervals(nil) = %v, want nil", got)
		}
		if got := normalizePrefixIntervalElements(nil, famV4); got != nil {
			t.Fatalf("normalizePrefixIntervalElements(nil) = %v, want nil", got)
		}
		if got := normalizePortIntervalElements(nil); got != nil {
			t.Fatalf("normalizePortIntervalElements(nil) = %v, want nil", got)
		}
		if out, ok := incBigEndian(nil); ok || out != nil {
			t.Fatalf("incBigEndian(nil) = (%v, %t), want (nil, false)", out, ok)
		}

		// Inverted port range must fail the plan closed.
		pInv := newBuildPlan(t, "xpf_inv_19362", hostInboundPriority)
		pInv.rule().l4Port(protoTCP, "dport", []nlPort{{2000, 1000}}, false).emit(verdictAccept()...)
		if pInv.err == nil {
			t.Fatal("inverted port range 2000-1000 must fail the plan closed")
		}

		// Direct addAnonSet with unnormalized interval elements must fail closed.
		badCases := [][]nftables.SetElement{
			// Unsorted
			{{Key: []byte{0x04, 0x00}}, {Key: []byte{0x04, 0x01}, IntervalEnd: true}, {Key: []byte{0x00, 0x16}}, {Key: []byte{0x00, 0x17}, IntervalEnd: true}},
			// Same-key END + START (adjacent unmerged)
			{{Key: []byte{0x00, 0x01}}, {Key: []byte{0x04, 0x00}, IntervalEnd: true}, {Key: []byte{0x04, 0x00}}},
			// Nested START + START
			{{Key: []byte{0x00, 0x00}}, {Key: []byte{0x00, 0x50}}, {Key: []byte{0x00, 0x51}, IntervalEnd: true}},
			// Leading IntervalEnd
			{{Key: []byte{0x00, 0x00}, IntervalEnd: true}, {Key: []byte{0x00, 0x50}}},
			// Wrong key width
			{{Key: []byte{0x01}}},
		}
		for i, bad := range badCases {
			p := newBuildPlan(t, "xpf_bad_19362", hostInboundPriority)
			if s := p.addAnonSet(nftables.TypeInetService, true, bad); s != nil || p.err == nil {
				t.Errorf("badCase %d: addAnonSet accepted unnormalized interval elements %v (err=%v)", i, bad, p.err)
			}
		}
	})
}

// TestIntervalSetNormalizationPortExhaustiveOracle19362 checks that the
// half-open SetElement encoding produced by normalizePortIntervalElements
// agrees on EVERY uint16 port (0..65535) with the mathematical union of the
// input closed intervals.
func TestIntervalSetNormalizationPortExhaustiveOracle19362(t *testing.T) {
	cases := [][]nlPort{
		{{22, 22}, {23, 23}, {1024, 2000}},
		{{1, 1023}, {1024, 65535}},
		{{0, 65535}, {80, 80}},
		{{1024, 65535}, {8080, 8080}},
		{{0, 0}, {1, 1}, {65534, 65534}, {65535, 65535}, {100, 200}},
		{{2001, 3000}, {1000, 2000}, {500, 999}, {1500, 2500}},
		{{80, 80}, {443, 443}, {80, 443}},
	}
	for ci, ports := range cases {
		els := normalizePortIntervalElements(ports)
		if err := validateNormalizedIntervalElements(els, 2); err != nil {
			t.Fatalf("case %d (%v): invalid normalized elements: %v", ci, ports, err)
		}
		for p := 0; p <= 65535; p++ {
			want := false
			for _, pt := range ports {
				if uint16(p) >= pt.lo && uint16(p) <= pt.hi {
					want = true
					break
				}
			}
			got := evalHalfOpenIntervalSet19362(els, uint16(p))
			if got != want {
				t.Fatalf("case %d (%v): port %d got=%t want=%t (els=%v)", ci, ports, p, got, want, els)
			}
		}
	}
}

// evalHalfOpenIntervalSet19362 mirrors Linux nft_rbtree_lookup on a canonical
// sorted half-open element sequence: find the greatest element with key <= k;
// key k is in the set iff that element exists and is NOT IntervalEnd.
func evalHalfOpenIntervalSet19362(els []nftables.SetElement, k uint16) bool {
	kb := []byte{byte(k >> 8), byte(k)}
	inSet := false
	for _, el := range els {
		if bytes.Compare(el.Key, kb) > 0 {
			break
		}
		inSet = !el.IntervalEnd
	}
	return inSet
}

func stringSliceEqual19362(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// --- real-kernel private-netns packet & boundary verdict tests --------------

type vethHarness19362 struct {
	testNS   netns.NsHandle
	peerNS   netns.NsHandle
	fwDev    string
	fwMAC    net.HardwareAddr
	fwV4     net.IP
	fwV6     net.IP
	peerIfID int
	peerMAC  net.HardwareAddr
}

func setupVethHarness19362(t *testing.T, fwDev, peerDev string) *vethHarness19362 {
	t.Helper()
	veth := &netlink.Veth{
		LinkAttrs: netlink.LinkAttrs{Name: fwDev},
		PeerName:  peerDev,
	}
	if err := netlink.LinkAdd(veth); err != nil {
		t.Fatalf("add veth %s/%s: %v", fwDev, peerDev, err)
	}
	testNS, err := netns.Get()
	if err != nil {
		t.Fatalf("get test netns: %v", err)
	}
	peerNS, err := netns.New()
	if err != nil {
		_ = testNS.Close()
		t.Fatalf("create peer netns: %v", err)
	}
	t.Cleanup(func() {
		_ = netns.Set(testNS)
		_ = peerNS.Close()
		_ = testNS.Close()
	})
	if err := netns.Set(testNS); err != nil {
		t.Fatalf("restore test netns: %v", err)
	}

	peerLink, err := netlink.LinkByName(peerDev)
	if err != nil {
		t.Fatalf("lookup %s: %v", peerDev, err)
	}
	if err := netlink.LinkSetNsFd(peerLink, int(peerNS)); err != nil {
		t.Fatalf("move %s to peer netns: %v", peerDev, err)
	}

	fwLink, err := netlink.LinkByName(fwDev)
	if err != nil {
		t.Fatalf("lookup %s: %v", fwDev, err)
	}
	// Disable rp_filter so arbitrary test source IPs (10/8, 128/1, 192.0.2/24,
	// 192.0.3/24, etc.) reach NF_INET_LOCAL_IN without reverse-path drops.
	for _, path := range []string{
		"/proc/sys/net/ipv4/conf/all/rp_filter",
		"/proc/sys/net/ipv4/conf/default/rp_filter",
		"/proc/sys/net/ipv4/conf/" + fwDev + "/rp_filter",
		"/proc/sys/net/ipv6/conf/" + fwDev + "/accept_dad",
	} {
		if err := os.WriteFile(path, []byte("0\n"), 0o644); err != nil {
			t.Fatalf("write sysctl %s: %v", path, err)
		}
	}

	fwV4Addr, err := netlink.ParseAddr("198.51.100.2/24")
	if err != nil {
		t.Fatalf("parse fw v4: %v", err)
	}
	if err := netlink.AddrAdd(fwLink, fwV4Addr); err != nil {
		t.Fatalf("add fw v4: %v", err)
	}
	fwV6Addr, err := netlink.ParseAddr("2001:db8:ffff::2/64")
	if err != nil {
		t.Fatalf("parse fw v6: %v", err)
	}
	fwV6Addr.Flags = unix.IFA_F_NODAD
	if err := netlink.AddrAdd(fwLink, fwV6Addr); err != nil {
		t.Fatalf("add fw v6: %v", err)
	}
	if err := netlink.LinkSetUp(fwLink); err != nil {
		t.Fatalf("set %s up: %v", fwDev, err)
	}
	// Refresh link to get hardware address after UP.
	fwLink, err = netlink.LinkByName(fwDev)
	if err != nil {
		t.Fatalf("re-lookup %s: %v", fwDev, err)
	}

	// Join IPv6 multicast groups ff02::1:2 and ff03::1:2 on fwDev so Linux
	// ip6_mc_input delivers packets addressed to those groups into
	// NF_INET_LOCAL_IN where lo0 and junos-host evaluate ip6 daddr sets.
	mcSock, err := unix.Socket(unix.AF_INET6, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("open ipv6 multicast socket: %v", err)
	}
	t.Cleanup(func() { _ = unix.Close(mcSock) })
	for _, group := range []string{"ff02::1:2", "ff03::1:2"} {
		mreq := &unix.IPv6Mreq{Interface: uint32(fwLink.Attrs().Index)}
		copy(mreq.Multiaddr[:], net.ParseIP(group).To16())
		if err := unix.SetsockoptIPv6Mreq(mcSock, unix.IPPROTO_IPV6, unix.IPV6_ADD_MEMBERSHIP, mreq); err != nil {
			t.Fatalf("IPV6_ADD_MEMBERSHIP(%s): %v", group, err)
		}
	}

	// Bring up peerDev in peerNS. Disable IPv6 on peerDev before UP so the
	// kernel does not emit unsolicited DAD/RS/MLD frames that could race raw
	// AF_PACKET ip6 daddr {ff00::/8, ff02::/16} counter assertions.
	if err := netns.Set(peerNS); err != nil {
		t.Fatalf("enter peer netns: %v", err)
	}
	peerDisableV6 := "/proc/sys/net/ipv6/conf/" + peerDev + "/disable_ipv6"
	if err := os.WriteFile(peerDisableV6, []byte("1\n"), 0o644); err != nil {
		_ = netns.Set(testNS)
		t.Fatalf("write sysctl %s: %v", peerDisableV6, err)
	}
	pLink, err := netlink.LinkByName(peerDev)
	if err != nil {
		_ = netns.Set(testNS)
		t.Fatalf("lookup %s in peerNS: %v", peerDev, err)
	}
	if err := netlink.LinkSetUp(pLink); err != nil {
		_ = netns.Set(testNS)
		t.Fatalf("set %s up: %v", peerDev, err)
	}
	pLink, err = netlink.LinkByName(peerDev)
	if err != nil {
		_ = netns.Set(testNS)
		t.Fatalf("re-lookup %s: %v", peerDev, err)
	}
	peerIfID := pLink.Attrs().Index
	peerMAC := append(net.HardwareAddr(nil), pLink.Attrs().HardwareAddr...)
	if err := netns.Set(testNS); err != nil {
		t.Fatalf("return to testNS: %v", err)
	}

	return &vethHarness19362{
		testNS:   testNS,
		peerNS:   peerNS,
		fwDev:    fwDev,
		fwMAC:    append(net.HardwareAddr(nil), fwLink.Attrs().HardwareAddr...),
		fwV4:     net.ParseIP("198.51.100.2").To4(),
		fwV6:     net.ParseIP("2001:db8:ffff::2").To16(),
		peerIfID: peerIfID,
		peerMAC:  peerMAC,
	}
}

func (h *vethHarness19362) sendUDP4(t *testing.T, srcIP string, dstIP net.IP, dstPort uint16) {
	t.Helper()
	src := net.ParseIP(srcIP).To4()
	if src == nil {
		t.Fatalf("invalid v4 src %q", srcIP)
	}
	frame := buildEthIPv4UDP19362(h.fwMAC, h.peerMAC, src, dstIP.To4(), 44444, dstPort, []byte("xpf19362"))
	h.sendRawFrame(t, frame)
}

func (h *vethHarness19362) sendUDP6(t *testing.T, srcIP string, dstIP net.IP, dstPort uint16) {
	t.Helper()
	src := net.ParseIP(srcIP).To16()
	dst := dstIP.To16()
	if src == nil || dst == nil {
		t.Fatalf("invalid v6 src=%q dst=%v", srcIP, dstIP)
	}
	dstMAC := h.fwMAC
	if dst[0] == 0xff {
		dstMAC = net.HardwareAddr{0x33, 0x33, dst[12], dst[13], dst[14], dst[15]}
	}
	frame := buildEthIPv6UDP19362(dstMAC, h.peerMAC, src, dst, 44444, dstPort, []byte("xpf19362"))
	h.sendRawFrame(t, frame)
}

func (h *vethHarness19362) sendRawFrame(t *testing.T, frame []byte) {
	t.Helper()
	if err := netns.Set(h.peerNS); err != nil {
		t.Fatalf("switch to peerNS: %v", err)
	}
	defer func() {
		if err := netns.Set(h.testNS); err != nil {
			t.Fatalf("restore testNS: %v", err)
		}
	}()
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, int(htons19362(unix.ETH_P_ALL)))
	if err != nil {
		t.Fatalf("AF_PACKET socket: %v", err)
	}
	defer func() { _ = unix.Close(fd) }()
	sa := &unix.SockaddrLinklayer{
		Protocol: htons19362(unix.ETH_P_ALL),
		Ifindex:  h.peerIfID,
	}
	if err := unix.Sendto(fd, frame, 0, sa); err != nil {
		t.Fatalf("sendto AF_PACKET: %v", err)
	}
}

func htons19362(v uint16) uint16 { return (v << 8) | (v >> 8) }

func ipChecksum19362(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i : i+2]))
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for (sum >> 16) != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func buildEthIPv4UDP19362(dstMAC, srcMAC net.HardwareAddr, srcIP, dstIP net.IP, srcPort, dstPort uint16, payload []byte) []byte {
	udpLen := 8 + len(payload)
	ipLen := 20 + udpLen
	buf := make([]byte, 14+ipLen)
	copy(buf[0:6], dstMAC)
	copy(buf[6:12], srcMAC)
	binary.BigEndian.PutUint16(buf[12:14], unix.ETH_P_IP)

	ip := buf[14 : 14+20]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(ipLen))
	ip[8] = 64
	ip[9] = unix.IPPROTO_UDP
	copy(ip[12:16], srcIP.To4())
	copy(ip[16:20], dstIP.To4())
	binary.BigEndian.PutUint16(ip[10:12], ipChecksum19362(ip))

	udp := buf[14+20:]
	binary.BigEndian.PutUint16(udp[0:2], srcPort)
	binary.BigEndian.PutUint16(udp[2:4], dstPort)
	binary.BigEndian.PutUint16(udp[4:6], uint16(udpLen))
	copy(udp[8:], payload)
	// UDP checksum over IPv4 pseudo-header.
	pseudo := make([]byte, 12+len(udp))
	copy(pseudo[0:4], srcIP.To4())
	copy(pseudo[4:8], dstIP.To4())
	pseudo[9] = unix.IPPROTO_UDP
	binary.BigEndian.PutUint16(pseudo[10:12], uint16(udpLen))
	copy(pseudo[12:], udp)
	csum := ipChecksum19362(pseudo)
	if csum == 0 {
		csum = 0xffff
	}
	binary.BigEndian.PutUint16(udp[6:8], csum)
	return buf
}

func buildEthIPv6UDP19362(dstMAC, srcMAC net.HardwareAddr, srcIP, dstIP net.IP, srcPort, dstPort uint16, payload []byte) []byte {
	udpLen := 8 + len(payload)
	buf := make([]byte, 14+40+udpLen)
	copy(buf[0:6], dstMAC)
	copy(buf[6:12], srcMAC)
	binary.BigEndian.PutUint16(buf[12:14], unix.ETH_P_IPV6)

	ip6 := buf[14 : 14+40]
	ip6[0] = 0x60
	binary.BigEndian.PutUint16(ip6[4:6], uint16(udpLen))
	ip6[6] = unix.IPPROTO_UDP
	ip6[7] = 64
	copy(ip6[8:24], srcIP.To16())
	copy(ip6[24:40], dstIP.To16())

	udp := buf[14+40:]
	binary.BigEndian.PutUint16(udp[0:2], srcPort)
	binary.BigEndian.PutUint16(udp[2:4], dstPort)
	binary.BigEndian.PutUint16(udp[4:6], uint16(udpLen))
	copy(udp[8:], payload)
	pseudo := make([]byte, 40+len(udp))
	copy(pseudo[0:16], srcIP.To16())
	copy(pseudo[16:32], dstIP.To16())
	binary.BigEndian.PutUint32(pseudo[32:36], uint32(udpLen))
	pseudo[39] = unix.IPPROTO_UDP
	copy(pseudo[40:], udp)
	csum := ipChecksum19362(pseudo)
	if csum == 0 {
		csum = 0xffff
	}
	binary.BigEndian.PutUint16(udp[6:8], csum)
	return buf
}

func lo0CounterPackets19362(t *testing.T, name string) uint64 {
	t.Helper()
	rows, err := ReadLo0Counters()
	if err != nil {
		t.Fatalf("ReadLo0Counters: %v", err)
	}
	for _, r := range rows {
		if r.Counter == name {
			return r.Packets
		}
	}
	return 0
}

func waitLo0PacketVerdict19362(t *testing.T, label, hitCtr, missCtr string, beforeHit, beforeMiss uint64, wantHit bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	var dHit, dMiss uint64
	for {
		dHit = lo0CounterPackets19362(t, hitCtr) - beforeHit
		dMiss = lo0CounterPackets19362(t, missCtr) - beforeMiss
		if dHit+dMiss >= 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s: probe packet never reached xpf_lo0 input hook (hit=%d miss=%d)", label, dHit, dMiss)
		}
		time.Sleep(5 * time.Millisecond)
	}
	if wantHit && (dHit != 1 || dMiss != 0) {
		t.Fatalf("%s: expected MATCH (hit=1, miss=0), got hit=%d miss=%d", label, dHit, dMiss)
	}
	if !wantHit && (dHit != 0 || dMiss != 1) {
		t.Fatalf("%s: expected NO-MATCH (hit=0, miss=1), got hit=%d miss=%d", label, dHit, dMiss)
	}
}

// TestLo0IntervalSetRealKernelVerdicts19362 installs real lo0 filters through
// InstallLo0 in a private network namespace and verifies BOTH Flush success
// (no -EEXIST/-ENOTEMPTY) AND live packet-match verdicts across every boundary
// key for nested, adjacent, top-of-range+interior, and unsorted/overlapping
// IPv4, IPv6, and port anonymous interval sets (#19362).
func TestLo0IntervalSetRealKernelVerdicts19362(t *testing.T) {
	enterPrivateNetns(t)
	h := setupVethHarness19362(t, "fwlo19362", "prlo19362")
	inst := NewNetlinkInstaller()

	type lo0Probe struct {
		desc    string
		v6      bool
		srcIP   string
		dstIP   net.IP // nil -> fwV4 / fwV6
		dstPort uint16
		wantHit bool
	}
	runLo0Case := func(label string, v4Terms, v6Terms []Lo0FilterTerm, probes []lo0Probe) {
		t.Helper()
		spec := Lo0FilterSpec{
			V4Terms: v4Terms,
			V6Terms: v6Terms,
		}
		if _, err := inst.InstallLo0(spec); err != nil {
			t.Fatalf("%s: InstallLo0 failed: %v", label, err)
		}
		for _, pr := range probes {
			beforeHit := lo0CounterPackets19362(t, "hit")
			beforeMiss := lo0CounterPackets19362(t, "miss")
			if pr.v6 {
				dst := pr.dstIP
				if dst == nil {
					dst = h.fwV6
				}
				h.sendUDP6(t, pr.srcIP, dst, pr.dstPort)
			} else {
				dst := pr.dstIP
				if dst == nil {
					dst = h.fwV4
				}
				h.sendUDP4(t, pr.srcIP, dst, pr.dstPort)
			}
			waitLo0PacketVerdict19362(t, label+"/"+pr.desc, "hit", "miss", beforeHit, beforeMiss, pr.wantHit)
		}
	}

	// (a) Nested IPv4 prefixes {10.0.0.0/8, 10.0.1.0/24} and IPv6 {2001:db8::/32, 2001:db8:1::/48}.
	// Pre-fix: kernel rejected the whole table install with -EEXIST/-ENOTEMPTY.
	runLo0Case("nested_v4_and_v6",
		[]Lo0FilterTerm{
			{Name: "nested-v4", SrcAddrs: []string{"10.0.0.0/8", "10.0.1.0/24"}, SrcConstrained: true, Count: "hit", Action: "discard"},
			{Name: "miss-v4", Count: "miss", Action: "discard"},
		},
		[]Lo0FilterTerm{
			{Name: "nested-v6", SrcAddrs: []string{"2001:db8::/32", "2001:db8:1::/48"}, SrcConstrained: true, Count: "hit", Action: "discard"},
			{Name: "miss-v6", Count: "miss", Action: "discard"},
		},
		[]lo0Probe{
			{desc: "v4_below", srcIP: "9.255.255.254", dstPort: 5555, wantHit: false},
			{desc: "v4_outer_low", srcIP: "10.0.0.5", dstPort: 5555, wantHit: true},
			{desc: "v4_inner", srcIP: "10.0.1.5", dstPort: 5555, wantHit: true},
			{desc: "v4_above_inner", srcIP: "10.0.2.5", dstPort: 5555, wantHit: true},
			{desc: "v4_above_outer", srcIP: "11.0.0.1", dstPort: 5555, wantHit: false},
			{desc: "v6_below", v6: true, srcIP: "2001:db7::1", dstPort: 5555, wantHit: false},
			{desc: "v6_outer_low", v6: true, srcIP: "2001:db8::5", dstPort: 5555, wantHit: true},
			{desc: "v6_inner", v6: true, srcIP: "2001:db8:1::5", dstPort: 5555, wantHit: true},
			{desc: "v6_above_inner", v6: true, srcIP: "2001:db8:2::5", dstPort: 5555, wantHit: true},
			{desc: "v6_above_outer", v6: true, srcIP: "2001:db9::1", dstPort: 5555, wantHit: false},
		},
	)

	// (b) Ascending adjacent ports [22, 23, 1024-2000].
	// Pre-fix: same-key 0017!end + 0017 caused port 23 to silently miss.
	runLo0Case("adjacent_ports_22_23_1024_2000",
		[]Lo0FilterTerm{
			{Name: "adj-ports", Protocols: []string{"udp"}, DestinationPorts: []string{"22", "23", "1024-2000"}, Count: "hit", Action: "discard"},
			{Name: "miss-ports", Count: "miss", Action: "discard"},
		},
		nil,
		[]lo0Probe{
			{desc: "port_21", srcIP: "198.51.100.10", dstPort: 21, wantHit: false},
			{desc: "port_22", srcIP: "198.51.100.10", dstPort: 22, wantHit: true},
			{desc: "port_23", srcIP: "198.51.100.10", dstPort: 23, wantHit: true},
			{desc: "port_24", srcIP: "198.51.100.10", dstPort: 24, wantHit: false},
			{desc: "port_1023", srcIP: "198.51.100.10", dstPort: 1023, wantHit: false},
			{desc: "port_1024", srcIP: "198.51.100.10", dstPort: 1024, wantHit: true},
			{desc: "port_2000", srcIP: "198.51.100.10", dstPort: 2000, wantHit: true},
			{desc: "port_2001", srcIP: "198.51.100.10", dstPort: 2001, wantHit: false},
		},
	)

	// (b2) Ascending adjacent top-of-range ports [1-1023, 1024-65535].
	// Pre-fix: same-key 0400!end + 0400 caused port 1024 to silently miss.
	runLo0Case("adjacent_ports_1_1023_1024_65535",
		[]Lo0FilterTerm{
			{Name: "adj-top-ports", Protocols: []string{"udp"}, DestinationPorts: []string{"1-1023", "1024-65535"}, Count: "hit", Action: "discard"},
			{Name: "miss-ports", Count: "miss", Action: "discard"},
		},
		nil,
		[]lo0Probe{
			{desc: "port_0_miss", srcIP: "198.51.100.10", dstPort: 0, wantHit: false},
			{desc: "port_1", srcIP: "198.51.100.10", dstPort: 1, wantHit: true},
			{desc: "port_1023", srcIP: "198.51.100.10", dstPort: 1023, wantHit: true},
			{desc: "port_1024", srcIP: "198.51.100.10", dstPort: 1024, wantHit: true},
			{desc: "port_65535", srcIP: "198.51.100.10", dstPort: 65535, wantHit: true},
		},
	)

	// (c) Top-of-range plus interior: {128.0.0.0/1, 192.0.2.0/24} (v4 saddr)
	// and {ff00::/8, ff02::/16} (v6 daddr).
	// Pre-fix: inner IntervalEnd closed the open top-of-range interval at
	// 192.0.3.0 / ff03:: so 192.0.3.1 and ff03::1:2 silently missed.
	runLo0Case("top_of_range_plus_interior",
		[]Lo0FilterTerm{
			{Name: "top-v4", SrcAddrs: []string{"128.0.0.0/1", "192.0.2.0/24"}, SrcConstrained: true, Count: "hit", Action: "discard"},
			{Name: "miss-v4", Count: "miss", Action: "discard"},
		},
		[]Lo0FilterTerm{
			{Name: "top-v6-mc", DstAddrs: []string{"ff00::/8", "ff02::/16"}, DstConstrained: true, Count: "hit", Action: "discard"},
			{Name: "miss-v6", Count: "miss", Action: "discard"},
		},
		[]lo0Probe{
			{desc: "v4_below_128", srcIP: "126.0.0.1", dstPort: 5555, wantHit: false},
			{desc: "v4_at_128", srcIP: "128.0.0.1", dstPort: 5555, wantHit: true},
			{desc: "v4_inner_192_0_2", srcIP: "192.0.2.5", dstPort: 5555, wantHit: true},
			{desc: "v4_above_inner_192_0_3", srcIP: "192.0.3.1", dstPort: 5555, wantHit: true},
			{desc: "v4_high_unicast", srcIP: "223.255.255.254", dstPort: 5555, wantHit: true},
			{desc: "v6_unicast_miss", v6: true, srcIP: "2001:db8:ffff::10", dstIP: h.fwV6, dstPort: 5555, wantHit: false},
			{desc: "v6_mc_inner_ff02", v6: true, srcIP: "2001:db8:ffff::10", dstIP: net.ParseIP("ff02::1:2"), dstPort: 5555, wantHit: true},
			{desc: "v6_mc_above_inner_ff03", v6: true, srcIP: "2001:db8:ffff::10", dstIP: net.ParseIP("ff03::1:2"), dstPort: 5555, wantHit: true},
		},
	)

	// (d) Unsorted / reverse-order / duplicate / overlapping v4, v6, and ports.
	runLo0Case("unsorted_duplicate_overlapping",
		[]Lo0FilterTerm{
			{
				Name:             "mixed-v4",
				Protocols:        []string{"udp"},
				SrcAddrs:         []string{"198.51.100.0/24", "10.0.2.0/24", "10.0.1.0/24", "10.0.1.0/24", "10.0.0.0/16"},
				SrcConstrained:   true,
				DestinationPorts: []string{"2001-3000", "1000-2000", "500-999", "1500-2500", "1000-2000"},
				Count:            "hit",
				Action:           "discard",
			},
			{Name: "miss-v4", Count: "miss", Action: "discard"},
		},
		[]Lo0FilterTerm{
			{
				Name:           "mixed-v6",
				SrcAddrs:       []string{"fd00:2::/32", "2001:db8:2::/48", "2001:db8::/32", "2001:db8::/32"},
				SrcConstrained: true,
				Count:          "hit",
				Action:         "discard",
			},
			{Name: "miss-v6", Count: "miss", Action: "discard"},
		},
		[]lo0Probe{
			{desc: "v4_port_499_miss", srcIP: "10.0.1.5", dstPort: 499, wantHit: false},
			{desc: "v4_port_500_hit", srcIP: "10.0.1.5", dstPort: 500, wantHit: true},
			{desc: "v4_port_999_hit", srcIP: "10.0.2.5", dstPort: 999, wantHit: true},
			{desc: "v4_port_1000_hit", srcIP: "10.0.2.5", dstPort: 1000, wantHit: true},
			{desc: "v4_port_2000_hit", srcIP: "198.51.100.5", dstPort: 2000, wantHit: true},
			{desc: "v4_port_2001_hit", srcIP: "198.51.100.5", dstPort: 2001, wantHit: true},
			{desc: "v4_port_3000_hit", srcIP: "198.51.100.5", dstPort: 3000, wantHit: true},
			{desc: "v4_port_3001_miss", srcIP: "198.51.100.5", dstPort: 3001, wantHit: false},
			{desc: "v4_ip_miss", srcIP: "10.1.0.1", dstPort: 1500, wantHit: false},
			{desc: "v6_nested_hit", v6: true, srcIP: "2001:db8:2::9", dstPort: 5555, wantHit: true},
			{desc: "v6_second_hit", v6: true, srcIP: "fd00:2::9", dstPort: 5555, wantHit: true},
			{desc: "v6_miss", v6: true, srcIP: "fd00:3::9", dstPort: 5555, wantHit: false},
		},
	)
}

func junosHostDenyPackets19362(t *testing.T, zone, family string) uint64 {
	t.Helper()
	rows, err := ReadHostInboundJunosHostDenyCounters()
	if err != nil {
		t.Fatalf("ReadHostInboundJunosHostDenyCounters: %v", err)
	}
	for _, r := range rows {
		if r.Scope == zone && r.Family == family {
			return r.Packets
		}
	}
	return 0
}

func zoneDenyPackets19362(t *testing.T, zone, family string) uint64 {
	t.Helper()
	rows, _, err := ReadHostInboundDenyCounters()
	if err != nil {
		t.Fatalf("ReadHostInboundDenyCounters: %v", err)
	}
	for _, r := range rows {
		if r.Zone == zone && r.Family == family {
			return r.Packets
		}
	}
	return 0
}

func waitJunosHostVerdict19362(t *testing.T, label, zone, family string, beforeJH, beforeZone uint64, wantJH bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	var dJH, dZone uint64
	for {
		dJH = junosHostDenyPackets19362(t, zone, family) - beforeJH
		dZone = zoneDenyPackets19362(t, zone, family) - beforeZone
		if dJH+dZone >= 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s: probe packet never reached xpf_hostinbound (jh=%d zone=%d)", label, dJH, dZone)
		}
		time.Sleep(5 * time.Millisecond)
	}
	if wantJH && (dJH != 1 || dZone != 0) {
		t.Fatalf("%s: expected junos-host MATCH (jh=1, zone=0), got jh=%d zone=%d", label, dJH, dZone)
	}
	if !wantJH && (dJH != 0 || dZone != 1) {
		t.Fatalf("%s: expected junos-host NO-MATCH / zone fallback (jh=0, zone=1), got jh=%d zone=%d", label, dJH, dZone)
	}
}

// TestHostInboundJunosHostIntervalSetRealKernelVerdicts19362 installs real
// host-inbound tables with junos-host policy rules via InstallHostInbound in a
// private netns and verifies Flush success AND exact per-key packet verdicts
// across nested, adjacent, top-of-range+interior (including {0.0.0.0/0, 10/8}
// and {ff00::/8, ff02::/16}), and unsorted/overlapping sets (#19362).
func TestHostInboundJunosHostIntervalSetRealKernelVerdicts19362(t *testing.T) {
	enterPrivateNetns(t)
	h := setupVethHarness19362(t, "fwjh19362", "prjh19362")
	inst := NewNetlinkInstaller()
	const zone = "untrust"

	type jhProbe struct {
		desc    string
		v6      bool
		srcIP   string
		dstIP   net.IP
		dstPort uint16
		wantJH  bool
	}
	runJHCase := func(label string, rulesV4, rulesV6 []JunosHostDenyRule, probes []jhProbe) {
		t.Helper()
		spec := HostInboundSpec{
			Views: []HostInboundZoneView{{
				Zone:           zone,
				V4Addrs:        []string{"198.51.100.2"},
				V6Addrs:        []string{"2001:db8:ffff::2"},
				IngressNetdevs: []string{h.fwDev},
			}},
			Programs: []JunosHostProgram{{
				Zone:           zone,
				IngressIfnames: []string{h.fwDev},
				RulesV4:        rulesV4,
				RulesV6:        rulesV6,
			}},
		}
		if err := inst.InstallHostInbound(spec); err != nil {
			t.Fatalf("%s: InstallHostInbound failed: %v", label, err)
		}
		for _, pr := range probes {
			fam := "ip"
			if pr.v6 {
				fam = "ip6"
			}
			beforeJH := junosHostDenyPackets19362(t, zone, fam)
			beforeZone := zoneDenyPackets19362(t, zone, fam)
			if pr.v6 {
				dst := pr.dstIP
				if dst == nil {
					dst = h.fwV6
				}
				h.sendUDP6(t, pr.srcIP, dst, pr.dstPort)
			} else {
				dst := pr.dstIP
				if dst == nil {
					dst = h.fwV4
				}
				h.sendUDP4(t, pr.srcIP, dst, pr.dstPort)
			}
			waitJunosHostVerdict19362(t, label+"/"+pr.desc, zone, fam, beforeJH, beforeZone, pr.wantJH)
		}
	}

	// (a) Nested IPv4 and IPv6 source prefixes.
	runJHCase("jh_nested_v4_v6",
		[]JunosHostDenyRule{
			{Family: "ip", Src: []string{"10.0.0.0/8", "10.0.1.0/24"}, DstAny: true, Verdict: config.JunosHostDrop},
		},
		[]JunosHostDenyRule{
			{Family: "ip6", Src: []string{"2001:db8::/32", "2001:db8:1::/48"}, DstAny: true, Verdict: config.JunosHostDrop},
		},
		[]jhProbe{
			{desc: "v4_inner", srcIP: "10.0.1.5", dstPort: 5555, wantJH: true},
			{desc: "v4_above_inner", srcIP: "10.0.2.5", dstPort: 5555, wantJH: true},
			{desc: "v4_outside", srcIP: "11.0.0.1", dstPort: 5555, wantJH: false},
			{desc: "v6_inner", v6: true, srcIP: "2001:db8:1::5", dstPort: 5555, wantJH: true},
			{desc: "v6_above_inner", v6: true, srcIP: "2001:db8:2::5", dstPort: 5555, wantJH: true},
			{desc: "v6_outside", v6: true, srcIP: "2001:db9::1", dstPort: 5555, wantJH: false},
		},
	)

	// (b) Ascending adjacent ports [22, 23, 1024-2000] and [1-1023, 1024-65535].
	runJHCase("jh_adjacent_ports_22_23_1024_2000",
		[]JunosHostDenyRule{{
			Family: "ip",
			SrcAny: true,
			DstAny: true,
			L4: []JunosHostDenyL4{{
				Proto: config.HostInboundProtoUDP,
				Ports: []PortRange{{22, 22}, {23, 23}, {1024, 2000}},
			}},
			Verdict: config.JunosHostDrop,
		}},
		nil,
		[]jhProbe{
			{desc: "port_21", srcIP: "198.51.100.10", dstPort: 21, wantJH: false},
			{desc: "port_22", srcIP: "198.51.100.10", dstPort: 22, wantJH: true},
			{desc: "port_23", srcIP: "198.51.100.10", dstPort: 23, wantJH: true},
			{desc: "port_24", srcIP: "198.51.100.10", dstPort: 24, wantJH: false},
			{desc: "port_1023", srcIP: "198.51.100.10", dstPort: 1023, wantJH: false},
			{desc: "port_1024", srcIP: "198.51.100.10", dstPort: 1024, wantJH: true},
			{desc: "port_2000", srcIP: "198.51.100.10", dstPort: 2000, wantJH: true},
			{desc: "port_2001", srcIP: "198.51.100.10", dstPort: 2001, wantJH: false},
		},
	)
	runJHCase("jh_adjacent_ports_1_1023_1024_65535",
		[]JunosHostDenyRule{{
			Family: "ip",
			SrcAny: true,
			DstAny: true,
			L4: []JunosHostDenyL4{{
				Proto: config.HostInboundProtoUDP,
				Ports: []PortRange{{1, 1023}, {1024, 65535}},
			}},
			Verdict: config.JunosHostDrop,
		}},
		nil,
		[]jhProbe{
			{desc: "port_0_miss", srcIP: "198.51.100.10", dstPort: 0, wantJH: false},
			{desc: "port_1", srcIP: "198.51.100.10", dstPort: 1, wantJH: true},
			{desc: "port_1023", srcIP: "198.51.100.10", dstPort: 1023, wantJH: true},
			{desc: "port_1024", srcIP: "198.51.100.10", dstPort: 1024, wantJH: true},
			{desc: "port_65535", srcIP: "198.51.100.10", dstPort: 65535, wantJH: true},
		},
	)

	// (c1) Top-of-range {0.0.0.0/0, 10.0.0.0/8} and {::/0, 2001:db8::/32} in
	// junos-host rules (where lo0AddrScope's /0 short-circuit does NOT run).
	runJHCase("jh_default_route_plus_interior",
		[]JunosHostDenyRule{
			{Family: "ip", Src: []string{"0.0.0.0/0", "10.0.0.0/8"}, DstAny: true, Verdict: config.JunosHostDrop},
		},
		[]JunosHostDenyRule{
			{Family: "ip6", Src: []string{"::/0", "2001:db8::/32"}, DstAny: true, Verdict: config.JunosHostDrop},
		},
		[]jhProbe{
			{desc: "v4_1_2_3_4_below_inner", srcIP: "1.2.3.4", dstPort: 5555, wantJH: true},
			{desc: "v4_10_inner", srcIP: "10.0.0.5", dstPort: 5555, wantJH: true},
			{desc: "v4_11_above_inner", srcIP: "11.0.0.1", dstPort: 5555, wantJH: true},
			{desc: "v4_198_51_100", srcIP: "198.51.100.5", dstPort: 5555, wantJH: true},
			{desc: "v6_below_inner", v6: true, srcIP: "2001:db7::1", dstPort: 5555, wantJH: true},
			{desc: "v6_inner", v6: true, srcIP: "2001:db8::5", dstPort: 5555, wantJH: true},
			{desc: "v6_above_inner", v6: true, srcIP: "2001:db9::1", dstPort: 5555, wantJH: true},
		},
	)

	// (d) Unsorted / reverse-order / duplicate / overlapping v4, v6, and ports.
	runJHCase("jh_unsorted_duplicate_overlapping",
		[]JunosHostDenyRule{{
			Family: "ip",
			Src:    []string{"198.51.100.0/24", "10.0.2.0/24", "10.0.1.0/24", "10.0.1.0/24", "10.0.0.0/16"},
			DstAny: true,
			L4: []JunosHostDenyL4{{
				Proto: config.HostInboundProtoUDP,
				Ports: []PortRange{{2001, 3000}, {1000, 2000}, {500, 999}, {1500, 2500}, {1000, 2000}},
			}},
			Verdict: config.JunosHostDrop,
		}},
		[]JunosHostDenyRule{{
			Family:  "ip6",
			Src:     []string{"fd00:2::/32", "2001:db8:2::/48", "2001:db8::/32", "2001:db8::/32"},
			DstAny:  true,
			Verdict: config.JunosHostDrop,
		}},
		[]jhProbe{
			{desc: "v4_port_499_miss", srcIP: "10.0.1.5", dstPort: 499, wantJH: false},
			{desc: "v4_port_500_hit", srcIP: "10.0.1.5", dstPort: 500, wantJH: true},
			{desc: "v4_port_2001_hit", srcIP: "198.51.100.5", dstPort: 2001, wantJH: true},
			{desc: "v4_port_3001_miss", srcIP: "198.51.100.5", dstPort: 3001, wantJH: false},
			{desc: "v4_ip_miss", srcIP: "10.1.0.1", dstPort: 1500, wantJH: false},
			{desc: "v6_nested_hit", v6: true, srcIP: "2001:db8:2::9", dstPort: 5555, wantJH: true},
			{desc: "v6_second_hit", v6: true, srcIP: "fd00:2::9", dstPort: 5555, wantJH: true},
			{desc: "v6_miss", v6: true, srcIP: "fd00:3::9", dstPort: 5555, wantJH: false},
		},
	)

	// (c2) Top-of-range {128.0.0.0/1, 192.0.2.0/24} and {ff00::/8, ff02::/16}.
	runJHCase("jh_top_of_range_plus_interior",
		[]JunosHostDenyRule{
			{Family: "ip", Src: []string{"128.0.0.0/1", "192.0.2.0/24"}, DstAny: true, Verdict: config.JunosHostDrop},
		},
		[]JunosHostDenyRule{
			{Family: "ip6", SrcAny: true, Dst: []string{"ff00::/8", "ff02::/16"}, Verdict: config.JunosHostDrop},
		},
		[]jhProbe{
			{desc: "v4_below_128", srcIP: "126.0.0.1", dstPort: 5555, wantJH: false},
			{desc: "v4_at_128", srcIP: "128.0.0.1", dstPort: 5555, wantJH: true},
			{desc: "v4_inner_192_0_2", srcIP: "192.0.2.5", dstPort: 5555, wantJH: true},
			{desc: "v4_above_inner_192_0_3", srcIP: "192.0.3.1", dstPort: 5555, wantJH: true},
			{desc: "v6_unicast_miss", v6: true, srcIP: "2001:db8:ffff::10", dstIP: h.fwV6, dstPort: 5555, wantJH: false},
			{desc: "v6_mc_ff02_hit", v6: true, srcIP: "2001:db8:ffff::10", dstIP: net.ParseIP("ff02::1:2"), dstPort: 5555, wantJH: true},
			{desc: "v6_mc_ff03_above_inner_hit", v6: true, srcIP: "2001:db8:ffff::10", dstIP: net.ParseIP("ff03::1:2"), dstPort: 5555, wantJH: true},
		},
	)

	// Verify kernel readback of the installed interval sets contains no
	// unmerged inner END keys or wrapped 0!end markers.
	c, err := nftables.New()
	if err != nil {
		t.Fatalf("nftables.New: %v", err)
	}
	tbl := &nftables.Table{Name: HostInboundTableName, Family: nftables.TableFamilyINet}
	sets, err := c.GetSets(tbl)
	if err != nil {
		t.Fatalf("GetSets: %v", err)
	}
	foundV4Top, foundV6Top := false, false
	for _, s := range sets {
		if !s.Interval {
			continue
		}
		els, err := c.GetSetElements(s)
		if err != nil {
			t.Fatalf("GetSetElements(%s): %v", s.Name, err)
		}
		var keys []string
		for _, el := range els {
			k := hex.EncodeToString(el.Key)
			if el.IntervalEnd {
				k += "!end"
			}
			keys = append(keys, k)
		}
		if len(keys) == 1 && keys[0] == "80000000" {
			foundV4Top = true
		}
		if len(keys) == 1 && keys[0] == "ff000000000000000000000000000000" {
			foundV6Top = true
		}
	}
	if !foundV4Top || !foundV6Top {
		t.Fatalf("kernel set readback did not hold canonical merged top-of-range sets: v4=%t v6=%t", foundV4Top, foundV6Top)
	}
}
