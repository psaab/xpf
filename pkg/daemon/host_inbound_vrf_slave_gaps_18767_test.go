package daemon

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/psaab/xpf/internal/testguard"
	"github.com/psaab/xpf/pkg/config"
	xnft "github.com/psaab/xpf/pkg/nftables"
	"golang.org/x/sys/unix"
)

// #18767: real-kernel netns cells for all four VRF-slave ingress gaps:
//   - C1: transit barrier pinhole (`xpf_transit_barrier` inet forward) must
//     carry a `meta sdifname` twin alongside `iifname` so routed transit
//     arriving on an allowlisted VRF slave passes, while a non-allowlisted
//     co-slave of the same VRF stays dropped.
//   - F1: unzoned VRF-member drops (`emitHostInboundUnzonedVRFIngressDrop`,
//     multicast/non-unicast unzoned VRF drops, and DHCP-backstop VRF drops)
//     must carry an `iifname` NDISC twin alongside `meta sdifname` so NDISC
//     packets (which present `iifname = member`, `sdif` unset) are dropped
//     consistently with non-VRF unzoned netdevs.
//   - F2: main-chain multicast and non-unicast guards must carry the #16861
//     `iifname {slaves}` NDISC twin for VRF scopes so a view with `ndp except`
//     denies multicast ND on a VRF member while a retaining view still admits it.
//   - O1: ambiguous-ingress drops (`IngressDenyNetdevs`, which can name a VRF
//     master per #14332) must exclude lifeline co-members via
//     `meta sdifname != {lifeline co-members}` so lifeline traffic on that VRF
//     survives both steady-state and cold-boot-fence drops while non-lifeline
//     co-members remain fail-closed.

const (
	vrfGapC1ChildEnv18767 = "XPF_VRF_GAP_C1_CHILD_18767"
	vrfGapF1ChildEnv18767 = "XPF_VRF_GAP_F1_CHILD_18767"
	vrfGapF2ChildEnv18767 = "XPF_VRF_GAP_F2_CHILD_18767"
	vrfGapO1ChildEnv18767 = "XPF_VRF_GAP_O1_CHILD_18767"
)

func TestTransitBarrierVRFSlavePinholeOnRealKernel18767(t *testing.T) {
	runLo0RealKernelNetnsTest(t, vrfGapC1ChildEnv18767,
		"TestTransitBarrierVRFSlavePinholeOnRealKernel18767",
		"NETNS-CHILD-STARTED-18767-C1", "NETNS-CHILD-PASSED-18767-C1",
		vrfGapC1Child18767Body)
}

func TestUnzonedVRFMemberNDISCDropOnRealKernel18767(t *testing.T) {
	runLo0RealKernelNetnsTest(t, vrfGapF1ChildEnv18767,
		"TestUnzonedVRFMemberNDISCDropOnRealKernel18767",
		"NETNS-CHILD-STARTED-18767-F1", "NETNS-CHILD-PASSED-18767-F1",
		vrfGapF1Child18767Body)
}

func TestMainChainVRFMemberNDPExceptDropOnRealKernel18767(t *testing.T) {
	runLo0RealKernelNetnsTest(t, vrfGapF2ChildEnv18767,
		"TestMainChainVRFMemberNDPExceptDropOnRealKernel18767",
		"NETNS-CHILD-STARTED-18767-F2", "NETNS-CHILD-PASSED-18767-F2",
		vrfGapF2Child18767Body)
}

func TestAmbiguousVRFIngressDropPreservesLifelineCoMemberOnRealKernel18767(t *testing.T) {
	runLo0RealKernelNetnsTest(t, vrfGapO1ChildEnv18767,
		"TestAmbiguousVRFIngressDropPreservesLifelineCoMemberOnRealKernel18767",
		"NETNS-CHILD-STARTED-18767-O1", "NETNS-CHILD-PASSED-18767-O1",
		vrfGapO1Child18767Body)
}

func mustRun18767(t *testing.T, name string, args ...string) {
	t.Helper()
	if out, err := exec.Command(name, args...).CombinedOutput(); err != nil {
		t.Fatalf("%s %s: %v: %s", name, strings.Join(args, " "), err, out)
	}
}

func spawnPeerNS18767(t *testing.T) string {
	t.Helper()
	selfNS, err := os.Readlink("/proc/thread-self/ns/net")
	if err != nil {
		t.Fatalf("read own netns: %v", err)
	}
	c := exec.Command("unshare", "-n", "sleep", "300")
	if err := c.Start(); err != nil {
		t.Fatalf("start peer namespace: %v", err)
	}
	t.Cleanup(func() { _ = c.Process.Kill(); _ = c.Wait() })
	pid := strconv.Itoa(c.Process.Pid)
	for range 300 {
		if ns, err := os.Readlink("/proc/" + pid + "/ns/net"); err == nil && ns != selfNS {
			return pid
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("peer %s never entered its own network namespace", pid)
	return ""
}

func installProbeTable18767(t *testing.T, tableName, match string) {
	t.Helper()
	c := exec.Command(findNft(), "-f", "-")
	c.Stdin = strings.NewReader("add table inet " + tableName + "\ndelete table inet " + tableName + "\n" +
		"table inet " + tableName + " {\n" +
		"  chain pre { type filter hook prerouting priority -300; policy accept; " + match + " counter comment \"pre\"; }\n" +
		"  chain in { type filter hook input priority 100; policy accept; " + match + " counter comment \"in\"; }\n}\n")
	if out, err := c.CombinedOutput(); err != nil {
		t.Fatalf("install probe table %s: %v: %s", tableName, err, out)
	}
}

func readProbeTable18767(t *testing.T, tableName string) (pre, in int) {
	t.Helper()
	out, err := exec.Command(findNft(), "list", "table", "inet", tableName).CombinedOutput()
	if err != nil {
		t.Fatalf("list probe table %s: %v: %s", tableName, err, out)
	}
	pre, in = -1, -1
	for _, m := range regexp.MustCompile(`counter packets (\d+) bytes \d+ comment "(pre|in)"`).FindAllStringSubmatch(string(out), -1) {
		n, _ := strconv.Atoi(m[1])
		if m[2] == "pre" {
			pre = n
		} else {
			in = n
		}
	}
	if pre < 0 || in < 0 {
		t.Fatalf("probe counters not found in %s:\n%s", tableName, out)
	}
	return pre, in
}

func peerMAC18767(t *testing.T, pid, peerDev string) string {
	t.Helper()
	out, err := exec.Command("nsenter", "-t", pid, "-n", "ip", "-o", "link", "show", peerDev).CombinedOutput()
	if err != nil {
		t.Fatalf("peer MAC of %s: %v: %s", peerDev, err, out)
	}
	f := strings.Fields(string(out))
	for i := range f {
		if f[i] == "link/ether" && i+1 < len(f) {
			return f[i+1]
		}
	}
	t.Fatalf("peer MAC of %s not found: %s", peerDev, out)
	return ""
}

func pinIPv6Neighbors18767(t *testing.T, hostDev, hostV6, pid, peerDev, peerV6 string) {
	t.Helper()
	ifc, err := net.InterfaceByName(hostDev)
	if err != nil {
		t.Fatalf("iface %s: %v", hostDev, err)
	}
	mustRun18767(t, "ip", "-6", "neigh", "replace", peerV6, "lladdr", peerMAC18767(t, pid, peerDev), "dev", hostDev, "nud", "permanent")
	mustRun18767(t, "nsenter", "-t", pid, "-n", "ip", "-6", "neigh", "replace", hostV6,
		"lladdr", ifc.HardwareAddr.String(), "dev", peerDev, "nud", "permanent")
}

// sendNDISCFromPeer18767 sends count real ICMPv6 Neighbor Solicitation (type
// 135) or Neighbor Advertisement (type 136) packets from inside peer PID's
// netns over peerDev to dstIP targeting targetIP.
func sendNDISCFromPeer18767(t *testing.T, pid, peerDev, dstIP, targetIP string, icmpType byte, count int) {
	t.Helper()
	dst := netip.MustParseAddr(dstIP).As16()
	target := netip.MustParseAddr(targetIP).As16()
	pkt := make([]byte, 24)
	pkt[0] = icmpType
	pkt[1] = 0 // code
	if icmpType == 136 {
		pkt[4] = 0x60 // Solicited | Override
	}
	copy(pkt[8:24], target[:])

	err := testguard.InNetnsPath("/proc/"+pid+"/ns/net", func() error {
		ifc, err := net.InterfaceByName(peerDev)
		if err != nil {
			return fmt.Errorf("peer iface %s: %w", peerDev, err)
		}
		fd, err := unix.Socket(unix.AF_INET6, unix.SOCK_RAW, unix.IPPROTO_ICMPV6)
		if err != nil {
			return fmt.Errorf("raw icmpv6 socket: %w", err)
		}
		defer unix.Close(fd)
		if err := unix.SetsockoptString(fd, unix.SOL_SOCKET, unix.SO_BINDTODEVICE, peerDev); err != nil {
			return fmt.Errorf("bind to device %s: %w", peerDev, err)
		}
		if err := unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_UNICAST_HOPS, 255); err != nil {
			return fmt.Errorf("unicast hops: %w", err)
		}
		if err := unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_MULTICAST_HOPS, 255); err != nil {
			return fmt.Errorf("multicast hops: %w", err)
		}
		if err := unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_MULTICAST_IF, ifc.Index); err != nil {
			return fmt.Errorf("multicast if: %w", err)
		}
		sa := &unix.SockaddrInet6{Addr: dst, ZoneId: uint32(ifc.Index)}
		for range count {
			if err := unix.Sendto(fd, pkt, 0, sa); err != nil {
				return fmt.Errorf("sendto %s: %w", dstIP, err)
			}
			time.Sleep(25 * time.Millisecond)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("send NDISC type=%d to %s via %s: %v", icmpType, dstIP, peerDev, err)
	}
}

func sendUDPFromPeer18767(t *testing.T, pid, peerDev, dstIP string, port, count int) {
	t.Helper()
	addr := netip.MustParseAddr(dstIP)
	err := testguard.InNetnsPath("/proc/"+pid+"/ns/net", func() error {
		ifc, err := net.InterfaceByName(peerDev)
		if err != nil {
			return fmt.Errorf("peer iface %s: %w", peerDev, err)
		}
		domain := unix.AF_INET
		if addr.Is6() {
			domain = unix.AF_INET6
		}
		fd, err := unix.Socket(domain, unix.SOCK_DGRAM, 0)
		if err != nil {
			return fmt.Errorf("udp socket: %w", err)
		}
		defer unix.Close(fd)
		if err := unix.SetsockoptString(fd, unix.SOL_SOCKET, unix.SO_BINDTODEVICE, peerDev); err != nil {
			return fmt.Errorf("bind to device %s: %w", peerDev, err)
		}
		var sa unix.Sockaddr
		if addr.Is4() {
			_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_BROADCAST, 1)
			sa = &unix.SockaddrInet4{Port: port, Addr: addr.As4()}
		} else {
			_ = unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_MULTICAST_IF, ifc.Index)
			sa = &unix.SockaddrInet6{Port: port, Addr: addr.As16(), ZoneId: uint32(ifc.Index)}
		}
		payload := []byte("probe-18767")
		for range count {
			if err := unix.Sendto(fd, payload, 0, sa); err != nil {
				return fmt.Errorf("udp sendto %s:%d: %w", dstIP, port, err)
			}
			time.Sleep(25 * time.Millisecond)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("send UDP to %s:%d via %s: %v", dstIP, port, peerDev, err)
	}
}

// vrfGapC1Child18767Body exercises C1: routed transit between VRF slaves under
// InstallArmedTransitFence. Both allowlisted slaves (ge-in, ge-out) must pass
// transit IPv4/IPv6 while a third co-slave of the SAME VRF (ge-denied) stays
// dropped by the forward chain's DROP policy.
func vrfGapC1Child18767Body(t *testing.T) {
	fmt.Println("NETNS-CHILD-STARTED-18767-C1")
	mustRun18767(t, "ip", "link", "set", "lo", "up")
	if err := os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1\n"), 0644); err != nil {
		t.Fatalf("enable ipv4 forwarding: %v", err)
	}
	if err := os.WriteFile("/proc/sys/net/ipv6/conf/all/forwarding", []byte("1\n"), 0644); err != nil {
		t.Fatalf("enable ipv6 forwarding: %v", err)
	}
	mustRun18767(t, "ip", "link", "add", "vrf-transit", "type", "vrf", "table", "201")
	mustRun18767(t, "ip", "link", "set", "vrf-transit", "up")

	type leg struct {
		dev, peerDev, v4, peerV4, v6, peerV6, gwV4, gwV6, pid string
	}
	legs := map[string]*leg{
		"ge-in":     {dev: "ge-in", peerDev: "pin", v4: "10.187.1.1/24", peerV4: "10.187.1.2/24", v6: "fd00:187:1::1/64", peerV6: "fd00:187:1::2/64", gwV4: "10.187.1.1", gwV6: "fd00:187:1::1"},
		"ge-out":    {dev: "ge-out", peerDev: "pout", v4: "10.187.2.1/24", peerV4: "10.187.2.2/24", v6: "fd00:187:2::1/64", peerV6: "fd00:187:2::2/64", gwV4: "10.187.2.1", gwV6: "fd00:187:2::1"},
		"ge-denied": {dev: "ge-denied", peerDev: "pden", v4: "10.187.3.1/24", peerV4: "10.187.3.2/24", v6: "fd00:187:3::1/64", peerV6: "fd00:187:3::2/64", gwV4: "10.187.3.1", gwV6: "fd00:187:3::1"},
	}
	for _, l := range legs {
		l.pid = spawnPeerNS18767(t)
		mustRun18767(t, "ip", "link", "add", l.dev, "type", "veth", "peer", "name", l.peerDev, "netns", l.pid)
		mustRun18767(t, "ip", "link", "set", l.dev, "master", "vrf-transit")
		mustRun18767(t, "ip", "addr", "add", l.v4, "dev", l.dev)
		mustRun18767(t, "ip", "-6", "addr", "add", l.v6, "dev", l.dev, "nodad")
		mustRun18767(t, "ip", "link", "set", l.dev, "up")
		for _, args := range [][]string{
			{"link", "set", "lo", "up"},
			{"addr", "add", l.peerV4, "dev", l.peerDev},
			{"-6", "addr", "add", l.peerV6, "dev", l.peerDev, "nodad"},
			{"link", "set", l.peerDev, "up"},
			{"route", "replace", "default", "via", l.gwV4},
			{"-6", "route", "replace", "default", "via", l.gwV6},
		} {
			mustRun18767(t, "nsenter", append([]string{"-t", l.pid, "-n", "ip"}, args...)...)
		}
	}

	pingFrom := func(from *leg, dst string, v6 bool) bool {
		args := []string{"-t", from.pid, "-n", "ping", "-c", "2", "-W", "1"}
		if v6 {
			args = append(args, "-6")
		}
		return exec.Command("nsenter", append(args, dst)...).Run() == nil
	}
	// Control: without barrier, both allowed and denied VRF slaves can forward.
	for _, tc := range []struct {
		name string
		from *leg
		dst  string
		v6   bool
	}{
		{"control-in-v4", legs["ge-in"], "10.187.2.2", false},
		{"control-in-v6", legs["ge-in"], "fd00:187:2::2", true},
		{"control-denied-v4", legs["ge-denied"], "10.187.2.2", false},
		{"control-denied-v6", legs["ge-denied"], "fd00:187:2::2", true},
	} {
		if !pingFrom(tc.from, tc.dst, tc.v6) {
			t.Fatalf("%s: forwarding control failed before barrier install", tc.name)
		}
	}

	inst := xnft.NewNetlinkInstaller()
	spec := xnft.ForwardFenceSpec{AllowedIfnames: []string{"ge-in", "ge-out"}}
	if err := inst.InstallArmedTransitFence(spec); err != nil && !xnft.IsTransitBarrierBridgeUnsupportedOnly(err) {
		t.Fatalf("InstallArmedTransitFence: %v", err)
	}
	t.Cleanup(func() { _ = inst.RemoveTransitBarrier() })

	failed := false
	for _, tc := range []struct {
		name string
		from *leg
		dst  string
		v6   bool
		want bool
	}{
		{"allowed-vrf-slave-v4", legs["ge-in"], "10.187.2.2", false, true},
		{"allowed-vrf-slave-v6", legs["ge-in"], "fd00:187:2::2", true, true},
		{"denied-vrf-coslave-v4", legs["ge-denied"], "10.187.2.2", false, false},
		{"denied-vrf-coslave-v6", legs["ge-denied"], "fd00:187:2::2", true, false},
	} {
		if got := pingFrom(tc.from, tc.dst, tc.v6); got != tc.want {
			t.Errorf("%s: forwarded=%v want %v", tc.name, got, tc.want)
			failed = true
		}
	}
	if failed {
		out, _ := exec.Command(findNft(), "list", "table", "inet", xnft.TransitBarrierTableName).CombinedOutput()
		t.Fatalf("C1 real-kernel cell failed; inet %s:\n%s", xnft.TransitBarrierTableName, out)
	}
	fmt.Println("NETNS-CHILD-PASSED-18767-C1")
}

// vrfGapF1Child18767Body exercises F1: NDISC arriving on an unzoned VRF slave
// (and on a DHCP-backstop VRF slave) carries iifname=member with sdif unset.
// Every unzoned VRF drop (unicast, catalog multicast ff02::5, non-unicast
// ff02::/16, and DHCP backstop FIB + fe80::/10) must drop it while a zoned
// ND-retaining co-member of the same VRF still admits multicast ND.
func vrfGapF1Child18767Body(t *testing.T) {
	fmt.Println("NETNS-CHILD-STARTED-18767-F1")
	mustRun18767(t, "ip", "link", "set", "lo", "up")
	mustRun18767(t, "ip", "link", "add", "vrf-f1", "type", "vrf", "table", "202")
	mustRun18767(t, "ip", "link", "set", "vrf-f1", "up")

	type leg struct {
		dev, peerDev, v6, peerV6, ll, peerLL, pid string
	}
	legs := map[string]*leg{
		"ge-unzoned": {dev: "ge-unzoned", peerDev: "punz", v6: "fd00:187:f1:1::1/64", peerV6: "fd00:187:f1:1::2/64", ll: "fe80::187:1/64", peerLL: "fe80::187:2/64"},
		"ge-dhcp":    {dev: "ge-dhcp", peerDev: "pdhcp", v6: "fd00:187:f1:2::1/64", peerV6: "fd00:187:f1:2::2/64", ll: "fe80::187:11/64", peerLL: "fe80::187:12/64"},
		"ge-zoned":   {dev: "ge-zoned", peerDev: "pzoned", v6: "fd00:187:f1:3::3/64", peerV6: "fd00:187:f1:3::9/64", ll: "fe80::187:21/64", peerLL: "fe80::187:22/64"},
	}
	for _, l := range legs {
		l.pid = spawnPeerNS18767(t)
		mustRun18767(t, "ip", "link", "add", l.dev, "type", "veth", "peer", "name", l.peerDev, "netns", l.pid)
		mustRun18767(t, "ip", "link", "set", l.dev, "master", "vrf-f1")
		mustRun18767(t, "ip", "-6", "addr", "add", l.v6, "dev", l.dev, "nodad")
		mustRun18767(t, "ip", "-6", "addr", "add", l.ll, "dev", l.dev, "nodad")
		mustRun18767(t, "ip", "link", "set", l.dev, "up")
		for _, args := range [][]string{
			{"link", "set", "lo", "up"},
			{"-6", "addr", "add", l.peerV6, "dev", l.peerDev, "nodad"},
			{"-6", "addr", "add", l.peerLL, "dev", l.peerDev, "nodad"},
			{"link", "set", l.peerDev, "up"},
		} {
			mustRun18767(t, "nsenter", append([]string{"-t", l.pid, "-n", "ip"}, args...)...)
		}
		pinIPv6Neighbors18767(t, l.dev, strings.Split(l.ll, "/")[0], l.pid, l.peerDev, strings.Split(l.peerLL, "/")[0])
	}
	// Pin global unicast neighbors on ge-unzoned and ge-dhcp so unicast NS/NA reaches input directly.
	pinIPv6Neighbors18767(t, "ge-unzoned", "fd00:187:f1:1::1", legs["ge-unzoned"].pid, "punz", "fd00:187:f1:1::2")
	pinIPv6Neighbors18767(t, "ge-dhcp", "fd00:187:f1:2::1", legs["ge-dhcp"].pid, "pdhcp", "fd00:187:f1:2::2")

	// Join ff02::5 on ge-unzoned so catalog-group NS reaches the input hook.
	unzIface, err := net.InterfaceByName("ge-unzoned")
	if err != nil {
		t.Fatalf("ge-unzoned iface: %v", err)
	}
	mcastFD, err := unix.Socket(unix.AF_INET6, unix.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatalf("mcast join socket: %v", err)
	}
	t.Cleanup(func() { _ = unix.Close(mcastFD) })
	if err := unix.SetsockoptIPv6Mreq(mcastFD, unix.IPPROTO_IPV6, unix.IPV6_JOIN_GROUP, &unix.IPv6Mreq{
		Multiaddr: netip.MustParseAddr("ff02::5").As16(),
		Interface: uint32(unzIface.Index),
	}); err != nil {
		t.Fatalf("join ff02::5 on ge-unzoned: %v", err)
	}

	// Install steady-state host-inbound with:
	// - a zoned view that admits any-service to fe80::187:1 (with ndp except so
	//   no global unscoped ND admit is emitted), so ONLY the earlier
	//   emitHostInboundUnzonedVRFIngressDrop can drop NDISC arriving on ge-unzoned
	// - a zoned ND-retaining co-member ge-zoned in the SAME vrf-f1 (positive control)
	// - ge-unzoned as an unzoned VRF slave (UnzonedIngressVRFSlaves)
	// - ge-dhcp as a DHCP-backstop VRF slave ONLY (UnleasedVRFSlavesV6, NOT UnleasedV6)
	spec := xnft.HostInboundSpec{
		Views: []xnft.HostInboundZoneView{
			{
				Zone:            "other",
				SystemServices:  []string{"ssh"},
				ProtocolsExcept: []string{"ndp"},
				V6Addrs:         []string{"fd00:187:f1:99::1"},
				IngressNetdevs:  []string{"lo"},
			},
			{
				Zone:            "open",
				SystemServices:  []string{"any-service"},
				ProtocolsExcept: []string{"ndp"},
				V6Addrs:         []string{"fe80::187:1"},
				IngressNetdevs:  []string{"lo"},
			},
			{
				Zone:             "zoned",
				SystemServices:   []string{"ssh"},
				V6Addrs:          []string{"fd00:187:f1:3::3"},
				IngressVRFScopes: []config.HostInboundVRFIngressScope{{Master: "vrf-f1", Slaves: []string{"ge-zoned"}}},
			},
		},
		UnzonedIngressVRFSlaves: []string{"ge-unzoned"},
		UnleasedVRFSlavesV6:     []string{"ge-dhcp"},
	}
	if err := xnft.NewNetlinkInstaller().InstallHostInbound(spec); err != nil {
		t.Fatalf("InstallHostInbound: %v", err)
	}

	failed := false
	// (a) Unicast link-local NDISC (NA type 136) to fe80::187:1 on ge-unzoned
	// exercises emitHostInboundUnzonedVRFIngressDrop (iifname=ge-unzoned, sdif unset).
	installProbeTable18767(t, "xpfprobe18767f1a", "ip6 daddr fe80::187:1 icmpv6 type 136")
	sendNDISCFromPeer18767(t, legs["ge-unzoned"].pid, "punz", "fe80::187:1", "fe80::187:1", 136, 3)
	pre, in := readProbeTable18767(t, "xpfprobe18767f1a")
	t.Logf("F1a unicast link-local NA on unzoned VRF slave: pre=%d in=%d", pre, in)
	if pre < 3 || in != 0 {
		t.Errorf("F1a unicast link-local NA on unzoned VRF slave: pre=%d (want >=3) in=%d (want 0)", pre, in)
		failed = true
	}

	// (b) Multicast NDISC (NS type 135) to ff02::1:ff00:1 on ge-unzoned
	// exercises emitHostInboundNonUnicastIngressGuards unzoned VRF slave drop.
	installProbeTable18767(t, "xpfprobe18767f1b", "ip6 daddr ff02::1:ff00:1 icmpv6 type 135")
	sendNDISCFromPeer18767(t, legs["ge-unzoned"].pid, "punz", "ff02::1:ff00:1", "fd00:187:f1:1::1", 135, 3)
	pre, in = readProbeTable18767(t, "xpfprobe18767f1b")
	t.Logf("F1b multicast NS on unzoned VRF slave: pre=%d in=%d", pre, in)
	if pre < 3 || in != 0 {
		t.Errorf("F1b multicast NS on unzoned VRF slave: pre=%d (want >=3) in=%d (want 0)", pre, in)
		failed = true
	}

	// (b2) Catalog multicast NDISC (NS type 135) to ff02::5 on ge-unzoned
	// exercises emitHostInboundMulticastGuardsNetlink unzoned VRF slave iifname twin.
	installProbeTable18767(t, "xpfprobe18767f1b2", "ip6 daddr ff02::5 icmpv6 type 135")
	sendNDISCFromPeer18767(t, legs["ge-unzoned"].pid, "punz", "ff02::5", "fd00:187:f1:1::1", 135, 3)
	pre, in = readProbeTable18767(t, "xpfprobe18767f1b2")
	t.Logf("F1b2 catalog-group ff02::5 NS on unzoned VRF slave: pre=%d in=%d", pre, in)
	if pre < 3 || in != 0 {
		t.Errorf("F1b2 catalog-group ff02::5 NS on unzoned VRF slave: pre=%d (want >=3) in=%d (want 0)", pre, in)
		failed = true
	}

	// (c) Unicast link-local NDISC (NA type 136) to fe80::187:11 on ge-dhcp
	// exercises emitDHCPBackstopDropNetlink VRF slave fe80::/10 iifname twin.
	installProbeTable18767(t, "xpfprobe18767f1c", "ip6 daddr fe80::187:11 icmpv6 type 136")
	sendNDISCFromPeer18767(t, legs["ge-dhcp"].pid, "pdhcp", "fe80::187:11", "fe80::187:11", 136, 3)
	pre, in = readProbeTable18767(t, "xpfprobe18767f1c")
	t.Logf("F1c link-local NA on DHCP-backstop VRF slave: pre=%d in=%d", pre, in)
	if pre < 3 || in != 0 {
		t.Errorf("F1c link-local NA on DHCP-backstop VRF slave: pre=%d (want >=3) in=%d (want 0)", pre, in)
		failed = true
	}

	// (d) Unicast global NDISC (NA type 136) to fd00:187:f1:2::1 on ge-dhcp
	// exercises emitDHCPBackstopDropNetlink VRF slave FIB iifname twin
	// (fd00:: is outside fe80::/10 and absent from every address list).
	installProbeTable18767(t, "xpfprobe18767f1d", "ip6 daddr fd00:187:f1:2::1 icmpv6 type 136")
	sendNDISCFromPeer18767(t, legs["ge-dhcp"].pid, "pdhcp", "fd00:187:f1:2::1", "fd00:187:f1:2::1", 136, 3)
	pre, in = readProbeTable18767(t, "xpfprobe18767f1d")
	t.Logf("F1d global unicast NA on DHCP-backstop VRF slave: pre=%d in=%d", pre, in)
	if pre < 3 || in != 0 {
		t.Errorf("F1d global unicast NA on DHCP-backstop VRF slave: pre=%d (want >=3) in=%d (want 0)", pre, in)
		failed = true
	}

	// (e) Positive control: multicast NS on zoned ND-retaining co-member ge-zoned
	// in the SAME vrf-f1 must still pass (proving vrf-f1 is not blanket-dropped).
	installProbeTable18767(t, "xpfprobe18767f1e", "ip6 daddr ff02::1:ff00:3 icmpv6 type 135")
	sendNDISCFromPeer18767(t, legs["ge-zoned"].pid, "pzoned", "ff02::1:ff00:3", "fd00:187:f1:3::3", 135, 3)
	pre, in = readProbeTable18767(t, "xpfprobe18767f1e")
	t.Logf("F1e multicast NS on zoned ND-retaining co-member of vrf-f1: pre=%d in=%d", pre, in)
	if pre < 3 || in < 3 {
		t.Errorf("F1e multicast NS on zoned ND-retaining co-member of vrf-f1: pre=%d in=%d (want both >=3)", pre, in)
		failed = true
	}

	if failed {
		out, _ := exec.Command(findNft(), "list", "table", "inet", xnft.HostInboundTableName).CombinedOutput()
		t.Fatalf("F1 real-kernel cell failed; inet %s:\n%s", xnft.HostInboundTableName, out)
	}
	fmt.Println("NETNS-CHILD-PASSED-18767-F1")
}

// vrfGapF2Child18767Body exercises F2: main-chain multicast & non-unicast
// guards for a VRF member whose zone excludes `ndp`. Multicast NS (ff02::1:ff00:1)
// and catalog-group NS (ff02::5) on that VRF member must be dropped in the main
// chain, while a sibling VRF member whose zone retains `ndp` still admits
// solicited-node multicast NS yet still drops catalog-group ff02::5 NS (pinning
// emitHostInboundMulticastGuardsNetlink's iifname twin independently of the
// non-unicast guard).
func vrfGapF2Child18767Body(t *testing.T) {
	fmt.Println("NETNS-CHILD-STARTED-18767-F2")
	mustRun18767(t, "ip", "link", "set", "lo", "up")
	mustRun18767(t, "ip", "link", "add", "vrf-f2", "type", "vrf", "table", "203")
	mustRun18767(t, "ip", "link", "set", "vrf-f2", "up")

	type leg struct {
		dev, peerDev, v6, peerV6, pid string
	}
	legs := map[string]*leg{
		"ge-nd-deny": {dev: "ge-nd-deny", peerDev: "pdeny", v6: "fd00:187:f2:1::1/64", peerV6: "fd00:187:f2:1::9/64"},
		"ge-nd-keep": {dev: "ge-nd-keep", peerDev: "pkeep", v6: "fd00:187:f2:2::2/64", peerV6: "fd00:187:f2:2::9/64"},
	}
	for _, l := range legs {
		l.pid = spawnPeerNS18767(t)
		mustRun18767(t, "ip", "link", "add", l.dev, "type", "veth", "peer", "name", l.peerDev, "netns", l.pid)
		mustRun18767(t, "ip", "link", "set", l.dev, "master", "vrf-f2")
		mustRun18767(t, "ip", "-6", "addr", "add", l.v6, "dev", l.dev, "nodad")
		mustRun18767(t, "ip", "link", "set", l.dev, "up")
		for _, args := range [][]string{
			{"link", "set", "lo", "up"},
			{"-6", "addr", "add", l.peerV6, "dev", l.peerDev, "nodad"},
			{"link", "set", l.peerDev, "up"},
		} {
			mustRun18767(t, "nsenter", append([]string{"-t", l.pid, "-n", "ip"}, args...)...)
		}
	}

	// Join ff02::5 on BOTH ge-nd-deny and ge-nd-keep so catalog-group NS reaches
	// the input hook on both views.
	mcastFD, err := unix.Socket(unix.AF_INET6, unix.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatalf("mcast join socket: %v", err)
	}
	t.Cleanup(func() { _ = unix.Close(mcastFD) })
	for _, dev := range []string{"ge-nd-deny", "ge-nd-keep"} {
		ifc, err := net.InterfaceByName(dev)
		if err != nil {
			t.Fatalf("%s iface: %v", dev, err)
		}
		if err := unix.SetsockoptIPv6Mreq(mcastFD, unix.IPPROTO_IPV6, unix.IPV6_JOIN_GROUP, &unix.IPv6Mreq{
			Multiaddr: netip.MustParseAddr("ff02::5").As16(),
			Interface: uint32(ifc.Index),
		}); err != nil {
			t.Fatalf("join ff02::5 on %s: %v", dev, err)
		}
	}

	spec := xnft.HostInboundSpec{
		Views: []xnft.HostInboundZoneView{
			{
				Zone:             "nddeny",
				SystemServices:   []string{"ssh"},
				ProtocolsExcept:  []string{"ndp"},
				V6Addrs:          []string{"fd00:187:f2:1::1"},
				IngressVRFScopes: []config.HostInboundVRFIngressScope{{Master: "vrf-f2", Slaves: []string{"ge-nd-deny"}}},
			},
			{
				Zone:             "ndkeep",
				SystemServices:   []string{"ssh"},
				V6Addrs:          []string{"fd00:187:f2:2::2"},
				IngressVRFScopes: []config.HostInboundVRFIngressScope{{Master: "vrf-f2", Slaves: []string{"ge-nd-keep"}}},
			},
		},
	}
	if err := xnft.NewNetlinkInstaller().InstallHostInbound(spec); err != nil {
		t.Fatalf("InstallHostInbound: %v", err)
	}

	failed := false
	// (a) Non-unicast ff02::/16 NS on ndp-except VRF member -> must be DROPPED.
	installProbeTable18767(t, "xpfprobe18767f2a", "ip6 daddr ff02::1:ff00:1 icmpv6 type 135")
	sendNDISCFromPeer18767(t, legs["ge-nd-deny"].pid, "pdeny", "ff02::1:ff00:1", "fd00:187:f2:1::1", 135, 3)
	pre, in := readProbeTable18767(t, "xpfprobe18767f2a")
	t.Logf("F2a multicast NS on ndp-except VRF slave: pre=%d in=%d", pre, in)
	if pre < 3 || in != 0 {
		t.Errorf("F2a multicast NS on ndp-except VRF slave: pre=%d (want >=3) in=%d (want 0)", pre, in)
		failed = true
	}

	// (b) Catalog multicast ff02::5 NS on ndp-except VRF member -> must be DROPPED.
	installProbeTable18767(t, "xpfprobe18767f2b", "ip6 daddr ff02::5 icmpv6 type 135")
	sendNDISCFromPeer18767(t, legs["ge-nd-deny"].pid, "pdeny", "ff02::5", "fd00:187:f2:1::1", 135, 3)
	pre, in = readProbeTable18767(t, "xpfprobe18767f2b")
	t.Logf("F2b catalog-group ff02::5 NS on ndp-except VRF slave: pre=%d in=%d", pre, in)
	if pre < 3 || in != 0 {
		t.Errorf("F2b catalog-group ff02::5 NS on ndp-except VRF slave: pre=%d (want >=3) in=%d (want 0)", pre, in)
		failed = true
	}

	// (c) Positive control: solicited-node multicast NS on ND-retaining VRF member -> must PASS.
	installProbeTable18767(t, "xpfprobe18767f2c", "ip6 daddr ff02::1:ff00:2 icmpv6 type 135")
	sendNDISCFromPeer18767(t, legs["ge-nd-keep"].pid, "pkeep", "ff02::1:ff00:2", "fd00:187:f2:2::2", 135, 3)
	pre, in = readProbeTable18767(t, "xpfprobe18767f2c")
	t.Logf("F2c multicast NS on ND-retaining VRF slave: pre=%d in=%d", pre, in)
	if pre < 3 || in < 3 {
		t.Errorf("F2c multicast NS on ND-retaining VRF slave: pre=%d in=%d (want both >=3)", pre, in)
		failed = true
	}

	// (d) Mutation-resistance pin: catalog multicast ff02::5 NS on ND-retaining
	// VRF member (no ospf) -> must be DROPPED by emitHostInboundMulticastGuardsNetlink's
	// iifname twin (the later ND accept / non-unicast guard would admit it).
	installProbeTable18767(t, "xpfprobe18767f2d", "ip6 daddr ff02::5 icmpv6 type 135")
	sendNDISCFromPeer18767(t, legs["ge-nd-keep"].pid, "pkeep", "ff02::5", "fd00:187:f2:2::2", 135, 3)
	pre, in = readProbeTable18767(t, "xpfprobe18767f2d")
	t.Logf("F2d catalog-group ff02::5 NS on ND-retaining VRF slave: pre=%d in=%d", pre, in)
	if pre < 3 || in != 0 {
		t.Errorf("F2d catalog-group ff02::5 NS on ND-retaining VRF slave: pre=%d (want >=3) in=%d (want 0)", pre, in)
		failed = true
	}

	if failed {
		out, _ := exec.Command(findNft(), "list", "table", "inet", xnft.HostInboundTableName).CombinedOutput()
		t.Fatalf("F2 real-kernel cell failed; inet %s:\n%s", xnft.HostInboundTableName, out)
	}
	fmt.Println("NETNS-CHILD-PASSED-18767-F2")
}

// vrfGapO1Child18767Body exercises O1: an ambiguous VRF master alongside a
// non-VRF ambiguous port (IngressDenyNetdevs: ["ge-amb-plain", "vrf-o1"]) with
// both single-slave (CmpOpNeq) and multi-slave (Lookup{Invert: true})
// LifelineVRFScopes. Verifies steady-state unicast, reply-direction stale-reply
// catalog traffic (UDP/53), IPv4/IPv6 catalog multicast (224.0.0.5, ff02::5),
// IPv4/IPv6 non-unicast (255.255.255.255, ff02::1), and cold-boot fence drops
// preserve lifeline co-members while failing closed on non-lifeline VRF
// co-members AND non-VRF ambiguous ingress (sdif == 0).
func vrfGapO1Child18767Body(t *testing.T) {
	fmt.Println("NETNS-CHILD-STARTED-18767-O1")
	mustRun18767(t, "ip", "link", "set", "lo", "up")
	mustRun18767(t, "ip", "link", "add", "vrf-o1", "type", "vrf", "table", "204")
	mustRun18767(t, "ip", "link", "set", "vrf-o1", "up")

	type leg struct {
		dev, peerDev, v4, peerV4, v6, peerV6, gwV4, gwV6, pid string
		vrf                                                   bool
		targetV4, targetV6                                    string
	}
	const (
		sharedV4      = "10.187.4.99"
		sharedV6      = "fd00:187:4:99::1"
		sharedPlainV4 = "10.187.43.99"
		sharedPlainV6 = "fd00:187:4:39::1"
	)
	legs := map[string]*leg{
		"fxp0":         {dev: "fxp0", peerDev: "pfxp0", v4: "10.187.4.1/24", peerV4: "10.187.4.2/24", v6: "fd00:187:4:1::1/64", peerV6: "fd00:187:4:1::2/64", gwV4: "10.187.4.1", gwV6: "fd00:187:4:1::1", vrf: true, targetV4: sharedV4, targetV6: sharedV6},
		"em0":          {dev: "em0", peerDev: "pem0", v4: "10.187.5.1/24", peerV4: "10.187.5.2/24", v6: "fd00:187:5:1::1/64", peerV6: "fd00:187:5:1::2/64", gwV4: "10.187.5.1", gwV6: "fd00:187:5:1::1", vrf: true, targetV4: sharedV4, targetV6: sharedV6},
		"ge-z1":        {dev: "ge-z1", peerDev: "pz1", v4: "10.187.41.1/24", peerV4: "10.187.41.2/24", v6: "fd00:187:4:11::1/64", peerV6: "fd00:187:4:11::2/64", gwV4: "10.187.41.1", gwV6: "fd00:187:4:11::1", vrf: true, targetV4: sharedV4, targetV6: sharedV6},
		"ge-amb-plain": {dev: "ge-amb-plain", peerDev: "pplain", v4: "10.187.43.1/24", peerV4: "10.187.43.2/24", v6: "fd00:187:4:31::1/64", peerV6: "fd00:187:4:31::2/64", gwV4: "10.187.43.1", gwV6: "fd00:187:4:31::1", vrf: false, targetV4: sharedPlainV4, targetV6: sharedPlainV6},
	}
	for _, l := range legs {
		l.pid = spawnPeerNS18767(t)
		mustRun18767(t, "ip", "link", "add", l.dev, "type", "veth", "peer", "name", l.peerDev, "netns", l.pid)
		if l.vrf {
			mustRun18767(t, "ip", "link", "set", l.dev, "master", "vrf-o1")
		}
		mustRun18767(t, "ip", "addr", "add", l.v4, "dev", l.dev)
		mustRun18767(t, "ip", "-6", "addr", "add", l.v6, "dev", l.dev, "nodad")
		mustRun18767(t, "ip", "link", "set", l.dev, "up")
		for _, args := range [][]string{
			{"link", "set", "lo", "up"},
			{"addr", "add", l.peerV4, "dev", l.peerDev},
			{"-6", "addr", "add", l.peerV6, "dev", l.peerDev, "nodad"},
			{"link", "set", l.peerDev, "up"},
			{"route", "replace", l.targetV4 + "/32", "via", l.gwV4},
			{"-6", "route", "replace", l.targetV6 + "/128", "via", l.gwV6},
			{"route", "replace", "224.0.0.0/4", "dev", l.peerDev},
		} {
			mustRun18767(t, "nsenter", append([]string{"-t", l.pid, "-n", "ip"}, args...)...)
		}
	}
	// Shared lifeline IP lives on fxp0 (in vrf-o1), and non-VRF ambiguous target
	// lives on ge-amb-plain; both are withheld into IngressDenyV4/V6.
	mustRun18767(t, "ip", "addr", "add", sharedV4+"/32", "dev", "fxp0")
	mustRun18767(t, "ip", "-6", "addr", "add", sharedV6+"/128", "dev", "fxp0", "nodad")
	mustRun18767(t, "ip", "addr", "add", sharedPlainV4+"/32", "dev", "ge-amb-plain")
	mustRun18767(t, "ip", "-6", "addr", "add", sharedPlainV6+"/128", "dev", "ge-amb-plain", "nodad")

	// Join 224.0.0.5 (IPv4) and ff02::5 (IPv6) on all 4 interfaces so the kernel
	// routes catalog multicast packets to the input hook.
	mcast4FD, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatalf("ipv4 mcast join socket: %v", err)
	}
	t.Cleanup(func() { _ = unix.Close(mcast4FD) })
	mcast6FD, err := unix.Socket(unix.AF_INET6, unix.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatalf("ipv6 mcast join socket: %v", err)
	}
	t.Cleanup(func() { _ = unix.Close(mcast6FD) })
	for _, dev := range []string{"fxp0", "em0", "ge-z1", "ge-amb-plain"} {
		ifc, err := net.InterfaceByName(dev)
		if err != nil {
			t.Fatalf("iface %s: %v", dev, err)
		}
		if err := unix.SetsockoptIPMreqn(mcast4FD, unix.IPPROTO_IP, unix.IP_ADD_MEMBERSHIP, &unix.IPMreqn{
			Multiaddr: netip.MustParseAddr("224.0.0.5").As4(),
			Ifindex:   int32(ifc.Index),
		}); err != nil {
			t.Fatalf("join 224.0.0.5 on %s: %v", dev, err)
		}
		if err := unix.SetsockoptIPv6Mreq(mcast6FD, unix.IPPROTO_IPV6, unix.IPV6_JOIN_GROUP, &unix.IPv6Mreq{
			Multiaddr: netip.MustParseAddr("ff02::5").As16(),
			Interface: uint32(ifc.Index),
		}); err != nil {
			t.Fatalf("join ff02::5 on %s: %v", dev, err)
		}
	}

	pingTarget := func(l *leg, v6 bool) bool {
		args := []string{"-t", l.pid, "-n", "ping", "-c", "2", "-W", "1"}
		dst := l.targetV4
		if v6 {
			args = append(args, "-6")
			dst = l.targetV6
		}
		return exec.Command("nsenter", append(args, dst)...).Run() == nil
	}

	failed := false
	checkUDP := func(label, dst string, port int, l *leg, wantPass bool) {
		tbl := "xpfprobe18767o1"
		fam := "ip"
		if netip.MustParseAddr(dst).Is6() {
			fam = "ip6"
		}
		installProbeTable18767(t, tbl, fam+" daddr "+dst+" udp dport "+strconv.Itoa(port))
		sendUDPFromPeer18767(t, l.pid, l.peerDev, dst, port, 3)
		pre, in := readProbeTable18767(t, tbl)
		t.Logf("%s (%s -> %s:%d): pre=%d in=%d wantPass=%v", label, l.dev, dst, port, pre, in, wantPass)
		if pre < 3 {
			t.Errorf("%s: pre=%d want >=3 (probe did not arrive)", label, pre)
			failed = true
			return
		}
		if wantPass && in < 3 {
			t.Errorf("%s: in=%d want >=3 (lifeline co-member was dropped)", label, in)
			failed = true
		}
		if !wantPass && in != 0 {
			t.Errorf("%s: in=%d want 0 (non-lifeline/non-VRF ambiguous ingress escaped drop)", label, in)
			failed = true
		}
	}

	// checkStaleReplyUDP53 originates an outbound UDP flow from (l.targetV4:53)
	// to (peerV4:peerPort) so Linux conntrack records the reply direction on
	// return packets to UDP/53 (catalog-denied on z1/z2), then sends 3 replies
	// from the peer back to l.targetV4:53 and checks whether xpf_hostinbound
	// passes or drops them.
	checkStaleReplyUDP53 := func(label string, l *leg, peerPort int, wantPass bool) {
		tbl := "xpfprobe18767o1sr"
		installProbeTable18767(t, tbl, "ip daddr "+l.targetV4+" udp sport "+strconv.Itoa(peerPort)+" udp dport 53")
		routerFD, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
		if err != nil {
			t.Fatalf("%s router udp socket: %v", label, err)
		}
		defer unix.Close(routerFD)
		_ = unix.SetsockoptInt(routerFD, unix.SOL_SOCKET, unix.SO_REUSEADDR, 1)
		bindDev := l.dev
		if l.vrf {
			bindDev = "vrf-o1"
		}
		if err := unix.SetsockoptString(routerFD, unix.SOL_SOCKET, unix.SO_BINDTODEVICE, bindDev); err != nil {
			t.Fatalf("%s bind router socket to %s: %v", label, bindDev, err)
		}
		localAddr := netip.MustParseAddr(l.targetV4).As4()
		if err := unix.Bind(routerFD, &unix.SockaddrInet4{Port: 53, Addr: localAddr}); err != nil {
			t.Fatalf("%s bind router %s:53: %v", label, l.targetV4, err)
		}
		peerIP := strings.Split(l.peerV4, "/")[0]
		peerAddr := netip.MustParseAddr(peerIP).As4()
		if err := unix.Sendto(routerFD, []byte("ct-seed"), 0, &unix.SockaddrInet4{Port: peerPort, Addr: peerAddr}); err != nil {
			t.Fatalf("%s seed conntrack %s:53 -> %s:%d: %v", label, l.targetV4, peerIP, peerPort, err)
		}
		err = testguard.InNetnsPath("/proc/"+l.pid+"/ns/net", func() error {
			fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
			if err != nil {
				return err
			}
			defer unix.Close(fd)
			_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_REUSEADDR, 1)
			if err := unix.SetsockoptString(fd, unix.SOL_SOCKET, unix.SO_BINDTODEVICE, l.peerDev); err != nil {
				return err
			}
			if err := unix.Bind(fd, &unix.SockaddrInet4{Port: peerPort, Addr: peerAddr}); err != nil {
				return err
			}
			for range 3 {
				if err := unix.Sendto(fd, []byte("ct-reply"), 0, &unix.SockaddrInet4{Port: 53, Addr: localAddr}); err != nil {
					return err
				}
				time.Sleep(25 * time.Millisecond)
			}
			return nil
		})
		if err != nil {
			t.Fatalf("%s send reply from %s: %v", label, l.dev, err)
		}
		pre, in := readProbeTable18767(t, tbl)
		t.Logf("%s (%s reply -> %s:53): pre=%d in=%d wantPass=%v", label, l.dev, l.targetV4, pre, in, wantPass)
		if pre < 3 {
			t.Errorf("%s: pre=%d want >=3 (reply probe did not arrive)", label, pre)
			failed = true
			return
		}
		if wantPass && in < 3 {
			t.Errorf("%s: in=%d want >=3 (lifeline reply-direction catalog traffic dropped by stale-reply guard)", label, in)
			failed = true
		}
		if !wantPass && in != 0 {
			t.Errorf("%s: in=%d want 0 (non-lifeline/non-VRF stale reply escaped drop)", label, in)
			failed = true
		}
	}

	inst := xnft.NewNetlinkInstaller()
	for modeIdx, mode := range []struct {
		name           string
		lifelineSlaves []string
		em0Passes      bool
	}{
		{"single_lifeline_cmpneq", []string{"fxp0"}, false},
		{"multi_lifeline_lookup_invert", []string{"em0", "fxp0"}, true},
	} {
		views := []xnft.HostInboundZoneView{
			{
				Zone:               "z1",
				SystemServices:     []string{"ssh"},
				V4Addrs:            []string{"10.187.41.1"},
				V6Addrs:            []string{"fd00:187:4:11::1"},
				IngressDenyV4:      []string{sharedV4, sharedPlainV4},
				IngressDenyV6:      []string{sharedV6, sharedPlainV6},
				IngressDenyNetdevs: []string{"ge-amb-plain", "vrf-o1"},
				LifelineVRFScopes:  []config.HostInboundVRFIngressScope{{Master: "vrf-o1", Slaves: mode.lifelineSlaves}},
			},
			{
				Zone:           "z2",
				SystemServices: []string{"https"},
				V4Addrs:        []string{"10.187.42.1"},
				V6Addrs:        []string{"fd00:187:4:21::1"},
			},
		}
		if err := inst.InstallHostInbound(xnft.HostInboundSpec{Views: views}); err != nil {
			t.Fatalf("%s InstallHostInbound: %v", mode.name, err)
		}

		// (a) Steady-state unicast to IngressDenyV4/V6 destinations:
		for _, tc := range []struct {
			dev  string
			want bool
		}{
			{"fxp0", true},
			{"em0", mode.em0Passes},
			{"ge-z1", false},
			{"ge-amb-plain", false},
		} {
			for _, v6 := range []bool{false, true} {
				if got := pingTarget(legs[tc.dev], v6); got != tc.want {
					t.Errorf("%s steady-unicast %s v6=%v: reachable=%v want %v", mode.name, tc.dev, v6, got, tc.want)
					failed = true
				}
			}
		}

		// (b) Steady-state reply-direction stale-reply guard (UDP/53):
		basePort := 41000 + modeIdx*100
		checkStaleReplyUDP53(mode.name+"/stale-reply-fxp0", legs["fxp0"], basePort+1, true)
		checkStaleReplyUDP53(mode.name+"/stale-reply-em0", legs["em0"], basePort+2, mode.em0Passes)
		checkStaleReplyUDP53(mode.name+"/stale-reply-ge-z1", legs["ge-z1"], basePort+3, false)
		checkStaleReplyUDP53(mode.name+"/stale-reply-ge-amb-plain", legs["ge-amb-plain"], basePort+4, false)

		// (c) Steady-state IPv4/IPv6 catalog multicast & non-unicast ambiguous drops:
		for _, probe := range []struct {
			tag  string
			dst  string
			port int
		}{
			{"mcast4", "224.0.0.5", 18767 + modeIdx*10},
			{"bcast4", "255.255.255.255", 18768 + modeIdx*10},
			{"mcast6", "ff02::5", 18769 + modeIdx*10},
			{"nonuni6", "ff02::1", 18770 + modeIdx*10},
		} {
			checkUDP(mode.name+"/steady-"+probe.tag+"-fxp0", probe.dst, probe.port, legs["fxp0"], true)
			checkUDP(mode.name+"/steady-"+probe.tag+"-em0", probe.dst, probe.port, legs["em0"], mode.em0Passes)
			checkUDP(mode.name+"/steady-"+probe.tag+"-ge-z1", probe.dst, probe.port, legs["ge-z1"], false)
			checkUDP(mode.name+"/steady-"+probe.tag+"-ge-amb-plain", probe.dst, probe.port, legs["ge-amb-plain"], false)
		}

		// (d) Cold-boot fence IPv4/IPv6 catalog multicast & non-unicast ambiguous drops:
		if err := inst.InstallColdBootFence(xnft.FenceSpec{Views: views}); err != nil {
			t.Fatalf("%s InstallColdBootFence: %v", mode.name, err)
		}
		for _, probe := range []struct {
			tag  string
			dst  string
			port int
		}{
			{"mcast4", "224.0.0.5", 18867 + modeIdx*10},
			{"bcast4", "255.255.255.255", 18868 + modeIdx*10},
			{"mcast6", "ff02::5", 18869 + modeIdx*10},
			{"nonuni6", "ff02::1", 18870 + modeIdx*10},
		} {
			checkUDP(mode.name+"/fence-"+probe.tag+"-fxp0", probe.dst, probe.port, legs["fxp0"], true)
			checkUDP(mode.name+"/fence-"+probe.tag+"-em0", probe.dst, probe.port, legs["em0"], mode.em0Passes)
			checkUDP(mode.name+"/fence-"+probe.tag+"-ge-z1", probe.dst, probe.port, legs["ge-z1"], false)
			checkUDP(mode.name+"/fence-"+probe.tag+"-ge-amb-plain", probe.dst, probe.port, legs["ge-amb-plain"], false)
		}
	}

	if failed {
		out, _ := exec.Command(findNft(), "list", "table", "inet", xnft.HostInboundTableName).CombinedOutput()
		t.Fatalf("O1 real-kernel cell failed; inet %s:\n%s", xnft.HostInboundTableName, out)
	}
	fmt.Println("NETNS-CHILD-PASSED-18767-O1")
}
