package daemon

import (
	"context"
	"fmt"
	"github.com/psaab/xpf/internal/testguard"
	"io"
	"net"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
	xnft "github.com/psaab/xpf/pkg/nftables"
	"golang.org/x/sys/unix"
)

// #18728 incident (loss gate, 2026-11-01): the lo0 implicit discard on node1
// dropped the cluster control link and the fabric. On the lab nodes em0 and
// the fabric IPVLAN are enslaved to the `vrf-mgmt` l3mdev, and for a VRF
// slave the input hook's iifname is the VRF MASTER (`vrf-mgmt`); the slave is
// only visible as sdifname. An iifname-only exemption therefore never matched
// them. This cell reproduces that shape on a real kernel in a private netns
// (node1 naming: em0 + fab1, an IPVLAN child of ge-7-0-0 as on the lab
// nodes; node0's fab0 is a plain veth), installs the lo0 table through the
// production netlink installer, and pings each address from its own peer
// namespace, sourced from the peer's own address:
//
//   - em0 and fab1 are VRF slaves and must stay reachable (exempt);
//   - fxp0 is a slave of the SAME VRF and must be dropped (not exempt), so
//     a fix that exempts the VRF master would fail here;
//   - ge-0-0-1 is an ordinary non-VRF port and must be dropped (control
//     that the implicit discard is installed at all).
//
// It also checks locally generated traffic: IPv4 the box sends to its own
// fxp0 address inside vrf-mgmt (iifname = sdifname = vrf-mgmt), IPv6 the box
// sends to its own fxp0 address inside vrf-mgmt (ping, TCP, and UDP — exempt
// via the #18786 output-hook reserved mark bit), and traffic in the default
// table (iifname lo) are exempt. The wire-spoof safety property is asserted
// directly: an IPv6 packet injected on fxp0 with the box's OWN address as
// source cannot carry the output-hook mark and must not get past the lo0 table
// (a prerouting counter in the same run proves it arrived).
const lo0VRFSlaveChild18728 = "XPF_LO0_VRF_SLAVE_CHILD_18728"

func runLo0RealKernelNetnsTest(t *testing.T, childEnv, testName, startedMarker, passedMarker string, body func(*testing.T)) {
	t.Helper()
	if os.Getenv(childEnv) == "1" {
		body(t)
		return
	}
	if findNft() == "" {
		if os.Getenv("XPF_REQUIRE_NETNS") != "" {
			t.Fatalf("nft not found (XPF_REQUIRE_NETNS is set)")
		}
		testguard.NetnsUnavailable(t, "nft not found")
	}
	for _, tool := range []string{"unshare", "ip", "nsenter", "ping", "sleep"} {
		if _, err := exec.LookPath(tool); err != nil {
			if os.Getenv("XPF_REQUIRE_NETNS") != "" {
				t.Fatalf("%s not available (XPF_REQUIRE_NETNS is set)", tool)
			}
			testguard.NetnsUnavailable(t, "%s not available", tool)
		}
	}
	cmd := testguard.ReexecCommand(t, "unshare", append(testguard.UnshareFlags("-rn"), os.Args[0], "-test.run",
		"^"+testName+"$", "-test.count=1", "-test.v")...)
	cmd.Env = append(os.Environ(), childEnv+"=1")
	out, err := cmd.CombinedOutput()
	testguard.RequireChildPass(t, testName, out, err)
	if !strings.Contains(string(out), startedMarker) || !strings.Contains(string(out), passedMarker) {
		t.Fatalf("real-kernel cell missing expected markers (%s/%s):\n%s", startedMarker, passedMarker, out)
	}
}

func TestLo0ImplicitDiscardExemptsVRFSlavesOnRealKernel18728(t *testing.T) {
	runLo0RealKernelNetnsTest(t, lo0VRFSlaveChild18728,
		"TestLo0ImplicitDiscardExemptsVRFSlavesOnRealKernel18728",
		"NETNS-CHILD-STARTED-18728", "NETNS-CHILD-PASSED-18728",
		lo0VRFSlaveChild18728Body)
}

func lo0VRFSlaveChild18728Body(t *testing.T) {
	fmt.Println("NETNS-CHILD-STARTED-18728")
	run := func(name string, args ...string) {
		t.Helper()
		if out, err := exec.Command(name, args...).CombinedOutput(); err != nil {
			t.Fatalf("%s %s: %v: %s", name, strings.Join(args, " "), err, out)
		}
	}
	selfNS, err := os.Readlink("/proc/thread-self/ns/net")
	if err != nil {
		t.Fatalf("read own netns: %v", err)
	}
	peer := func() string {
		t.Helper()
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
	run("ip", "link", "set", "lo", "up")
	run("ip", "link", "add", "vrf-mgmt", "type", "vrf", "table", "999")
	run("ip", "link", "set", "vrf-mgmt", "up")
	type link struct {
		dev, peerDev, v4, peerV4, v6, peerV6 string
		vrf                                  bool
		pid                                  string
		// ipvlanParent, when set, makes dev an IPVLAN (l2) child of a veth
		// named ipvlanParent whose peer end is peerDev: the lab's fabric
		// shape, where the IPVLAN child is the VRF slave (and so the sdif).
		ipvlanParent string
	}
	// One topology carries both nodes' role netdevs, so a node0 or a node1
	// config is checked against the same kernel (#18728 incident: node1
	// naming, em0 and fab1 as vrf-mgmt slaves).
	links := map[string]*link{
		"em0":      {dev: "em0", peerDev: "pem0", v4: "10.99.12.2/30", peerV4: "10.99.12.1/30", v6: "fd00:99:12::2/64", peerV6: "fd00:99:12::1/64", vrf: true},
		"fab0":     {dev: "fab0", peerDev: "pfab0", v4: "10.99.13.6/30", peerV4: "10.99.13.5/30", v6: "fd00:99:13::6/64", peerV6: "fd00:99:13::5/64", vrf: true},
		"fab1":     {dev: "fab1", peerDev: "pfab1", v4: "10.99.13.2/30", peerV4: "10.99.13.1/30", v6: "fd00:99:13:1::2/64", peerV6: "fd00:99:13:1::1/64", vrf: true, ipvlanParent: "ge-7-0-0"},
		"fxp0":     {dev: "fxp0", peerDev: "pfxp", v4: "10.136.126.134/24", peerV4: "10.136.126.113/24", v6: "fd00:136::134/64", peerV6: "fd00:136::113/64", vrf: true},
		"ge-0-0-1": {dev: "ge-0-0-1", peerDev: "pdata", v4: "10.0.61.1/24", peerV4: "10.0.61.100/24", v6: "fd00:61::1/64", peerV6: "fd00:61::100/64", vrf: false},
	}
	for _, l := range links {
		l.pid = peer()
		if l.ipvlanParent != "" {
			run("ip", "link", "add", l.ipvlanParent, "type", "veth", "peer", "name", l.peerDev, "netns", l.pid)
			run("ip", "link", "set", l.ipvlanParent, "up")
			run("ip", "link", "add", "link", l.ipvlanParent, "name", l.dev, "type", "ipvlan", "mode", "l2")
		} else {
			run("ip", "link", "add", l.dev, "type", "veth", "peer", "name", l.peerDev, "netns", l.pid)
		}
		if l.vrf {
			run("ip", "link", "set", l.dev, "master", "vrf-mgmt")
		}
		run("ip", "addr", "add", l.v4, "dev", l.dev)
		run("ip", "-6", "addr", "add", l.v6, "dev", l.dev, "nodad")
		run("ip", "link", "set", l.dev, "up")
		for _, args := range [][]string{
			{"link", "set", "lo", "up"},
			{"addr", "add", l.peerV4, "dev", l.peerDev},
			{"-6", "addr", "add", l.peerV6, "dev", l.peerDev, "nodad"},
			{"link", "set", l.peerDev, "up"},
		} {
			run("nsenter", append([]string{"-t", l.pid, "-n", "ip"}, args...)...)
		}
	}
	addrOf := func(cidr string) string { return strings.Split(cidr, "/")[0] }
	// Pin IPv6 neighbors both ways on the NOT-exempt ports (fxp0 and
	// ge-0-0-1). The implicit drop discards neighbor discovery there (an NA
	// reaches the input hook with the INGRESS device as iifname, sdif 0: the
	// VRF code keeps the ingress device for NDISC), so with dynamic ND those
	// IPv6 rows would measure ND, not the echo verdict. That made the fxp0
	// IPv6 "NOT exempt" row read unreachable even under a mutant that
	// accepts all IPv6 with iifname vrf-mgmt (#18755 review seat AE). The
	// exempt ports (em0, fab0, fab1) keep dynamic ND on purpose: their IPv6
	// rows also prove that ND on a VRF slave, which matches the exemption
	// by iifname rather than sdifname, gets through.
	peerMAC := func(l *link) string {
		t.Helper()
		out, err := exec.Command("nsenter", "-t", l.pid, "-n", "ip", "-o", "link", "show", l.peerDev).CombinedOutput()
		f := strings.Fields(string(out))
		for i := range f {
			if f[i] == "link/ether" && i+1 < len(f) {
				return f[i+1]
			}
		}
		t.Fatalf("peer MAC of %s: %v: %s", l.peerDev, err, out)
		return ""
	}
	for _, name := range []string{"fxp0", "ge-0-0-1"} {
		l := links[name]
		ifc, err := net.InterfaceByName(l.dev)
		if err != nil {
			t.Fatalf("%s: %v", l.dev, err)
		}
		run("ip", "-6", "neigh", "replace", addrOf(l.peerV6), "lladdr", peerMAC(l), "dev", l.dev, "nud", "permanent")
		run("nsenter", "-t", l.pid, "-n", "ip", "-6", "neigh", "replace", addrOf(l.v6),
			"lladdr", ifc.HardwareAddr.String(), "dev", l.peerDev, "nud", "permanent")
	}
	// Spoof fixture: a second own address on fxp0 that the fxp0 peer also
	// holds, so the peer can send a packet whose SOURCE is one of the box's
	// own IPv6 addresses to the box's fxp0 address. The peer resolves the
	// target with a static neighbor (an NA from the box would be addressed
	// to its own address and never leave it).
	fxp := links["fxp0"]
	const spoofSrc6 = "fd00:136::135"
	run("ip", "-6", "addr", "add", spoofSrc6+"/64", "dev", "fxp0", "nodad")
	run("nsenter", "-t", fxp.pid, "-n", "ip", "-6", "addr", "add", spoofSrc6+"/128", "dev", fxp.peerDev, "nodad")
	fxpIf, err := net.InterfaceByName("fxp0")
	if err != nil {
		t.Fatalf("fxp0: %v", err)
	}
	run("nsenter", "-t", fxp.pid, "-n", "ip", "-6", "neigh", "replace", addrOf(fxp.v6),
		"lladdr", fxpIf.HardwareAddr.String(), "dev", fxp.peerDev, "nud", "permanent")
	// The probe table counts the spoofed echo requests at prerouting (they
	// arrived: the positive control) and at input AFTER xpf_lo0 (priority
	// 100 > the lo0 chain's 0): a packet the lo0 table drops is never seen
	// there.
	probe := func(fresh bool) (pre, in int) {
		t.Helper()
		match := "ip6 saddr " + spoofSrc6 + " ip6 daddr " + addrOf(fxp.v6) + " icmpv6 type echo-request"
		if fresh {
			c := exec.Command(findNft(), "-f", "-")
			c.Stdin = strings.NewReader("add table inet xpfprobe18728\ndelete table inet xpfprobe18728\n" +
				"table inet xpfprobe18728 {\n" +
				"  chain pre { type filter hook prerouting priority -300; policy accept; " + match + " counter comment \"pre\"; }\n" +
				"  chain in { type filter hook input priority 100; policy accept; " + match + " counter comment \"in\"; }\n}\n")
			if out, err := c.CombinedOutput(); err != nil {
				t.Fatalf("install probe table: %v: %s", err, out)
			}
			return 0, 0
		}
		out, err := exec.Command(findNft(), "list", "table", "inet", "xpfprobe18728").CombinedOutput()
		if err != nil {
			t.Fatalf("list probe table: %v: %s", err, out)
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
			t.Fatalf("probe counters not found:\n%s", out)
		}
		return pre, in
	}
	// ping reaches one of this namespace's addresses from the link's peer,
	// SOURCED from the peer's own address. Without -I the fxp0 peer would
	// pick the spoof fixture's /128 below (longest matching prefix), the
	// reply would be addressed to one of the box's own addresses, and the
	// IPv6 fxp0 row would read unreachable whatever the lo0 table did.
	ping := func(l *link, v6 bool) bool {
		args := []string{"-t", l.pid, "-n", "ping", "-c", "2", "-W", "1", "-I", addrOf(l.peerV4)}
		addr := addrOf(l.v4)
		if v6 {
			args = []string{"-t", l.pid, "-n", "ping", "-6", "-c", "2", "-W", "1", "-I", addrOf(l.peerV6)}
			addr = addrOf(l.v6)
		}
		return exec.Command("nsenter", append(args, addr)...).Run() == nil
	}
	// localPing pings one of this namespace's own addresses from inside the
	// namespace: bound to the VRF device (`ping -I vrf-mgmt`; `ip vrf exec`
	// needs cgroup BPF that a user namespace lacks) or in the default table.
	localPing := func(addr string, v6, inVRF bool) bool {
		args := []string{"-c", "2", "-W", "1"}
		if v6 {
			args = append(args, "-6")
		}
		if inVRF {
			args = append(args, "-I", "vrf-mgmt")
		}
		return exec.Command("ping", append(args, addr)...).Run() == nil
	}
	// localTCPVRF6 and localUDPVRF6 prove (#18786) that the output-hook mark
	// survives vrf_local_xmit for BOTH directions of TCP (SYN, SYN-ACK, ACK,
	// payload, reply) and UDP (datagram + reply) inside vrf-mgmt, not just
	// ICMPv6 echo.
	bindVRF := func(dev string) func(network, address string, c syscall.RawConn) error {
		return func(_, _ string, c syscall.RawConn) error {
			var sockErr error
			if err := c.Control(func(fd uintptr) {
				sockErr = unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, dev)
			}); err != nil {
				return err
			}
			return sockErr
		}
	}
	localTCPVRF6 := func(addr string) error {
		lc := net.ListenConfig{Control: bindVRF("vrf-mgmt")}
		ln, err := lc.Listen(context.Background(), "tcp6", net.JoinHostPort(addr, "0"))
		if err != nil {
			return fmt.Errorf("listen tcp6 in vrf-mgmt: %w", err)
		}
		defer ln.Close()
		srvErr := make(chan error, 1)
		go func() {
			conn, err := ln.Accept()
			if err != nil {
				srvErr <- err
				return
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
			buf := make([]byte, 4)
			if _, err := io.ReadFull(conn, buf); err != nil {
				srvErr <- err
				return
			}
			_, err = conn.Write([]byte("pong"))
			srvErr <- err
		}()
		dialer := net.Dialer{Timeout: 2 * time.Second, Control: bindVRF("vrf-mgmt")}
		conn, err := dialer.Dial("tcp6", ln.Addr().String())
		if err != nil {
			return fmt.Errorf("dial tcp6 in vrf-mgmt: %w", err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := conn.Write([]byte("ping")); err != nil {
			return fmt.Errorf("write tcp6 in vrf-mgmt: %w", err)
		}
		reply := make([]byte, 4)
		if _, err := io.ReadFull(conn, reply); err != nil {
			return fmt.Errorf("read tcp6 reply in vrf-mgmt: %w", err)
		}
		if string(reply) != "pong" {
			return fmt.Errorf("tcp6 reply = %q, want pong", reply)
		}
		return <-srvErr
	}
	localUDPVRF6 := func(addr string) error {
		lc := net.ListenConfig{Control: bindVRF("vrf-mgmt")}
		pc, err := lc.ListenPacket(context.Background(), "udp6", net.JoinHostPort(addr, "0"))
		if err != nil {
			return fmt.Errorf("listen udp6 in vrf-mgmt: %w", err)
		}
		defer pc.Close()
		srvErr := make(chan error, 1)
		go func() {
			_ = pc.SetDeadline(time.Now().Add(2 * time.Second))
			buf := make([]byte, 16)
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				srvErr <- err
				return
			}
			_, err = pc.WriteTo(buf[:n], from)
			srvErr <- err
		}()
		dialer := net.Dialer{Timeout: 2 * time.Second, Control: bindVRF("vrf-mgmt")}
		conn, err := dialer.Dial("udp6", pc.LocalAddr().String())
		if err != nil {
			return fmt.Errorf("dial udp6 in vrf-mgmt: %w", err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := conn.Write([]byte("udp6")); err != nil {
			return fmt.Errorf("write udp6 in vrf-mgmt: %w", err)
		}
		reply := make([]byte, 16)
		n, err := conn.Read(reply)
		if err != nil {
			return fmt.Errorf("read udp6 reply in vrf-mgmt: %w", err)
		}
		if string(reply[:n]) != "udp6" {
			return fmt.Errorf("udp6 reply = %q, want udp6", reply[:n])
		}
		return <-srvErr
	}

	// #18786 RPM exact-match fwmark pin fixture: table 7000 routes
	// fd00:200::/64 out fxp0 via fxp0's peer, matched ONLY by exact-match
	// `fwmark 0x1000/0xffffffff` (the exact shape pkg/routing/probe_pin.go
	// installs). Table 999 (vrf-mgmt) has a decoy route for fd00:200::/64 out
	// em0 so the initial VRF lookup succeeds and enters OUTPUT with
	// oifname="vrf-mgmt"; if the output-hook mark rule wrongly OR'd
	// 0x80000000 onto remote-bound VRF IPv6 packets, vrf_process_v6_outbound
	// would miss `fwmark 0x1000/0xffffffff` (0x80001000 != 0x1000) and misroute
	// to em0 instead of fxp0.
	const rpmDst6 = "fd00:200::1"
	const rpmMark = uint32(0x1000)
	run("nsenter", "-t", fxp.pid, "-n", "ip", "-6", "addr", "add", rpmDst6+"/64", "dev", fxp.peerDev, "nodad")
	run("ip", "-6", "route", "replace", "fd00:200::/64", "dev", "em0", "table", "999")
	run("ip", "-6", "route", "replace", "fd00:200::/64", "via", addrOf(fxp.peerV6), "dev", "fxp0", "table", "7000")
	run("ip", "-6", "rule", "add", "pref", "50", "fwmark", "0x1000/0xffffffff", "lookup", "7000")
	rpmProbe := func(fresh bool) (exactOnFxp, leakedBit, arrivedPeer int) {
		t.Helper()
		if fresh {
			c := exec.Command(findNft(), "-f", "-")
			c.Stdin = strings.NewReader("add table inet xpfrpm18786\ndelete table inet xpfrpm18786\n" +
				"table inet xpfrpm18786 {\n" +
				"  chain post { type filter hook postrouting priority 0; policy accept;\n" +
				"    oifname \"fxp0\" ip6 daddr " + rpmDst6 + " udp dport 33445 meta mark 0x1000 counter comment \"exact\";\n" +
				"    ip6 daddr " + rpmDst6 + " udp dport 33445 meta mark & 0x80000000 == 0x80000000 counter comment \"leaked\";\n" +
				"  }\n}\n")
			if out, err := c.CombinedOutput(); err != nil {
				t.Fatalf("install rpm postrouting probe: %v: %s", err, out)
			}
			pc := exec.Command("nsenter", "-t", fxp.pid, "-n", findNft(), "-f", "-")
			pc.Stdin = strings.NewReader("add table inet xpfrpmpeer18786\ndelete table inet xpfrpmpeer18786\n" +
				"table inet xpfrpmpeer18786 {\n" +
				"  chain pre { type filter hook prerouting priority -300; policy accept;\n" +
				"    iifname \"" + fxp.peerDev + "\" ip6 daddr " + rpmDst6 + " udp dport 33445 counter comment \"peer\";\n" +
				"  }\n}\n")
			if out, err := pc.CombinedOutput(); err != nil {
				t.Fatalf("install rpm peer probe: %v: %s", err, out)
			}
			return 0, 0, 0
		}
		out, err := exec.Command(findNft(), "list", "table", "inet", "xpfrpm18786").CombinedOutput()
		if err != nil {
			t.Fatalf("list rpm probe: %v: %s", err, out)
		}
		exactOnFxp, leakedBit, arrivedPeer = -1, -1, -1
		for _, m := range regexp.MustCompile(`counter packets (\d+) bytes \d+ comment "(exact|leaked)"`).FindAllStringSubmatch(string(out), -1) {
			n, _ := strconv.Atoi(m[1])
			if m[2] == "exact" {
				exactOnFxp = n
			} else {
				leakedBit = n
			}
		}
		pout, err := exec.Command("nsenter", "-t", fxp.pid, "-n", findNft(), "list", "table", "inet", "xpfrpmpeer18786").CombinedOutput()
		if err != nil {
			t.Fatalf("list rpm peer probe: %v: %s", err, pout)
		}
		for _, m := range regexp.MustCompile(`counter packets (\d+) bytes \d+ comment "(peer)"`).FindAllStringSubmatch(string(pout), -1) {
			arrivedPeer, _ = strconv.Atoi(m[1])
		}
		if exactOnFxp < 0 || leakedBit < 0 || arrivedPeer < 0 {
			t.Fatalf("rpm probe counters missing: main=%s peer=%s", out, pout)
		}
		return exactOnFxp, leakedBit, arrivedPeer
	}
	sendRemoteMarkedVRF6 := func() error {
		dialer := net.Dialer{
			Timeout: 2 * time.Second,
			Control: func(_, _ string, c syscall.RawConn) error {
				var sockErr error
				if err := c.Control(func(fd uintptr) {
					if err := unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, "vrf-mgmt"); err != nil {
						sockErr = err
						return
					}
					sockErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, int(rpmMark))
				}); err != nil {
					return err
				}
				return sockErr
			},
		}
		conn, err := dialer.Dial("udp6", net.JoinHostPort(rpmDst6, "33445"))
		if err != nil {
			return err
		}
		defer conn.Close()
		_, err = conn.Write([]byte("rpm-pin-18786"))
		return err
	}

	nodeCfg := func(fabric, member string) *config.Config {
		cfg := &config.Config{}
		cfg.System.Lo0FilterInputV4 = "protect-re"
		cfg.System.Lo0FilterInputV6 = "protect-re6"
		cfg.Firewall.FiltersInet = map[string]*config.FirewallFilter{"protect-re": {Name: "protect-re"}}
		cfg.Firewall.FiltersInet6 = map[string]*config.FirewallFilter{"protect-re6": {Name: "protect-re6"}}
		cfg.Chassis.Cluster = &config.ClusterConfig{ControlInterface: "em0"}
		cfg.Interfaces.Interfaces = map[string]*config.InterfaceConfig{
			"em0":  {Name: "em0", Units: map[int]*config.InterfaceUnit{0: {Number: 0, Addresses: []string{"10.99.12.2/30"}}}},
			fabric: {Name: fabric, FabricMembers: []string{member}},
			"fxp0": {Name: "fxp0", Units: map[int]*config.InterfaceUnit{0: {Number: 0, DHCP: true}}},
		}
		return cfg
	}
	failed := false
	for _, node := range []struct {
		name, fabric, member string
	}{
		{"node0", "fab0", "ge-0/0/0"},
		{"node1", "fab1", "ge-7/0/0"},
	} {
		spec := toNftLo0Spec(nodeCfg(node.fabric, node.member), "protect-re", "protect-re6")
		if !spec.ImplicitDiscardV4 || !spec.ImplicitDiscardV6 {
			t.Fatalf("%s fixture: both empty lo0 filters must carry the implicit discard: %+v", node.name, spec)
		}
		if _, err := xnft.NewNetlinkInstaller().InstallLo0(spec); err != nil {
			t.Fatalf("%s InstallLo0: %v", node.name, err)
		}
		for _, c := range []struct {
			dev  string
			want bool
			why  string
		}{
			{"em0", true, "VRF-slave control link, exempt"},
			{node.fabric, true, "VRF-slave local fabric, exempt"},
			{"fxp0", false, "slave of the same VRF, NOT exempt"},
			{"ge-0-0-1", false, "non-VRF data port, NOT exempt"},
		} {
			for _, v6 := range []bool{false, true} {
				if got := ping(links[c.dev], v6); got != c.want {
					t.Errorf("%s %s v6=%v (%s): reachable=%v want %v", node.name, c.dev, v6, c.why, got, c.want)
					failed = true
				}
			}
		}
		// Locally generated traffic: IPv4 inside vrf-mgmt to the box's own
		// fxp0 address (iifname = sdifname = vrf-mgmt) is exempt, the VRF
		// analogue of `lo`; in the default table to the data port's address
		// (iifname lo) both families are exempt. The fxp0-RECEIVED rows above
		// stay dropped (sdifname fxp0), so the IPv4 exemption is keyed on
		// sdifname.
		for _, c := range []struct {
			name, addr string
			v6, inVRF  bool
		}{
			{"local in vrf-mgmt to own fxp0", addrOf(links["fxp0"].v4), false, true},
			{"local in default table to own ge-0-0-1", addrOf(links["ge-0-0-1"].v4), false, false},
			{"local in default table to own ge-0-0-1", addrOf(links["ge-0-0-1"].v6), true, false},
		} {
			if !localPing(c.addr, c.v6, c.inVRF) {
				t.Errorf("%s %s v6=%v: locally generated traffic was dropped (must be exempt)", node.name, c.name, c.v6)
				failed = true
			}
		}
		// #18786: IPv6 inside vrf-mgmt to the box's own fxp0 address MUST now
		// pass for ICMPv6 ping, TCP (bidirectional), and UDP (bidirectional)
		// via the output-hook reserved mark bit, while the wire-spoofed
		// own-source IPv6 row below stays DROPPED (wire packets cannot carry
		// the mark).
		if !localPing(addrOf(fxp.v6), true, true) {
			t.Errorf("%s local in vrf-mgmt to own fxp0 v6 (ping): dropped (must be exempt via #18786 output-hook mark)", node.name)
			failed = true
		}
		if err := localTCPVRF6(addrOf(fxp.v6)); err != nil {
			t.Errorf("%s local in vrf-mgmt to own fxp0 v6 (tcp): %v", node.name, err)
			failed = true
		}
		if err := localUDPVRF6(addrOf(fxp.v6)); err != nil {
			t.Errorf("%s local in vrf-mgmt to own fxp0 v6 (udp): %v", node.name, err)
			failed = true
		}
		probe(true)
		_ = exec.Command("nsenter", "-t", fxp.pid, "-n", "ping", "-6", "-c", "3", "-i", "0.2", "-W", "1",
			"-I", spoofSrc6, addrOf(fxp.v6)).Run()
		pre, in := probe(false)
		t.Logf("%s own-source IPv6 injected on fxp0: prerouting=%d input-after-lo0=%d", node.name, pre, in)
		if pre < 3 || in != 0 {
			t.Errorf("%s own-source IPv6 injected on fxp0: prerouting=%d (want >= 3: it arrived) input-after-lo0=%d (want 0: the implicit discard must drop it)",
				node.name, pre, in)
			failed = true
		}
		// #18786 RPM exact-match fwmark pin check: remote-bound IPv6 out of
		// vrf-mgmt with SO_MARK=0x1000 must NOT get 0x80000000 OR'd onto it,
		// so `ip -6 rule pref 50 fwmark 0x1000/0xffffffff lookup 7000` still
		// steers it out fxp0 to the peer (not the decoy em0 route in table 999).
		rpmProbe(true)
		if err := sendRemoteMarkedVRF6(); err != nil {
			t.Errorf("%s remote VRF IPv6 RPM probe send: %v", node.name, err)
			failed = true
		}
		time.Sleep(50 * time.Millisecond)
		exactOnFxp, leakedBit, arrivedPeer := rpmProbe(false)
		t.Logf("%s remote VRF IPv6 RPM fwmark 0x1000: exact_on_fxp0=%d leaked_0x80000000=%d arrived_peer=%d",
			node.name, exactOnFxp, leakedBit, arrivedPeer)
		if exactOnFxp < 1 || leakedBit != 0 || arrivedPeer < 1 {
			t.Errorf("%s remote-bound VRF IPv6 RPM fwmark pin broken: exact_on_fxp0=%d (want >=1) leaked_0x80000000=%d (want 0) arrived_peer=%d (want >=1)",
				node.name, exactOnFxp, leakedBit, arrivedPeer)
			failed = true
		}
	}
	if failed {
		out, _ := exec.Command(findNft(), "list", "table", "inet", xnft.Lo0TableName).CombinedOutput()
		t.Logf("table:\n%s", out)
		return
	}
	fmt.Println("NETNS-CHILD-PASSED-18728")
}

// #18747: real-kernel cross-family isolation proof for `inet xpf_lo0`.
// Runs inside an isolated user+network namespace (`unshare -rn`) with a veth
// peer namespace and live IPv4 + IPv6 TCP/22 listeners and dynamic IPv6 ND:
//
//  1. family inet-only filter ending in `then discard` (with NO inet6 filter):
//     IPv6 ND resolves dynamically and IPv6 TCP/22 connects; positive control:
//     unmatched IPv4 TCP/22 is dropped.
//  2. family inet `protocol tcp destination-port 22 then accept` + family inet6
//     `then discard`: IPv4 TCP/22 connects, while IPv6 TCP/22 is DROPPED (the
//     inet accept term must NOT admit IPv6 ahead of inet6 discard). Same when
//     inet6 relies on the #18728 implicit final discard.
//  3. family inet6-only filter ending in `then discard`: IPv4 TCP/22 connects;
//     positive control: IPv6 TCP/22 is dropped. And family inet6 TCP/22 accept
//     does NOT admit IPv4 TCP/22 ahead of family inet discard.
const lo0CrossFamilyChild18747 = "XPF_LO0_CROSS_FAMILY_CHILD_18747"

func TestLo0CrossFamilyIsolationOnRealKernel18747(t *testing.T) {
	runLo0RealKernelNetnsTest(t, lo0CrossFamilyChild18747,
		"TestLo0CrossFamilyIsolationOnRealKernel18747",
		"NETNS-CHILD-STARTED-18747", "NETNS-CHILD-PASSED-18747",
		lo0CrossFamilyChild18747Body)
}

func lo0CrossFamilyChild18747Body(t *testing.T) {
	fmt.Println("NETNS-CHILD-STARTED-18747")
	run := func(name string, args ...string) {
		t.Helper()
		if out, err := exec.Command(name, args...).CombinedOutput(); err != nil {
			t.Fatalf("%s %s: %v: %s", name, strings.Join(args, " "), err, out)
		}
	}
	selfNS, err := os.Readlink("/proc/thread-self/ns/net")
	if err != nil {
		t.Fatalf("read own netns: %v", err)
	}
	peerCmd := exec.Command("unshare", "-n", "sleep", "300")
	if err := peerCmd.Start(); err != nil {
		t.Fatalf("start peer namespace: %v", err)
	}
	t.Cleanup(func() { _ = peerCmd.Process.Kill(); _ = peerCmd.Wait() })
	peerPID := strconv.Itoa(peerCmd.Process.Pid)
	for range 300 {
		if ns, err := os.Readlink("/proc/" + peerPID + "/ns/net"); err == nil && ns != selfNS {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	run("ip", "link", "set", "lo", "up")
	run("ip", "link", "add", "ge-0-0-1", "type", "veth", "peer", "name", "pdata", "netns", peerPID)
	run("ip", "addr", "add", "10.0.61.1/24", "dev", "ge-0-0-1")
	run("ip", "-6", "addr", "add", "fd00:61::1/64", "dev", "ge-0-0-1", "nodad")
	run("ip", "link", "set", "ge-0-0-1", "up")
	for _, args := range [][]string{
		{"link", "set", "lo", "up"},
		{"addr", "add", "10.0.61.100/24", "dev", "pdata"},
		{"-6", "addr", "add", "fd00:61::100/64", "dev", "pdata", "nodad"},
		{"link", "set", "pdata", "up"},
	} {
		run("nsenter", append([]string{"-t", peerPID, "-n", "ip"}, args...)...)
	}

	// Listen on TCP port 22 on both IPv4 and IPv6 in this namespace.
	ln4, err := net.Listen("tcp4", "10.0.61.1:22")
	if err != nil {
		t.Fatalf("listen tcp4 :22: %v", err)
	}
	t.Cleanup(func() { _ = ln4.Close() })
	ln6, err := net.Listen("tcp6", "[fd00:61::1]:22")
	if err != nil {
		t.Fatalf("listen tcp6 :22: %v", err)
	}
	t.Cleanup(func() { _ = ln6.Close() })
	acceptLoop := func(ln net.Listener) {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}
	go acceptLoop(ln4)
	go acceptLoop(ln6)

	// Re-exec the dial helper inside the peer namespace with zero external
	// tool dependencies beyond nsenter, checking both exit status and the
	// helper's "--- PASS:" witness line (#19066).
	dialFromPeer := func(target string) bool {
		return dialFromPeerNetns(peerPID, target)
	}
	flushV6Neigh := func() {
		_ = exec.Command("ip", "-6", "neigh", "flush", "dev", "ge-0-0-1").Run()
		_ = exec.Command("nsenter", "-t", peerPID, "-n", "ip", "-6", "neigh", "flush", "dev", "pdata").Run()
	}
	pingV6FromPeer := func() bool {
		return exec.Command("nsenter", "-t", peerPID, "-n", "ping", "-6", "-c", "2", "-W", "1", "fd00:61::1").Run() == nil
	}

	inst := xnft.NewNetlinkInstaller()
	install := func(cfg *config.Config, v4, v6 string) {
		t.Helper()
		spec := toNftLo0Spec(cfg, v4, v6)
		if _, err := inst.InstallLo0(spec); err != nil {
			t.Fatalf("InstallLo0(%q, %q): %v", v4, v6, err)
		}
	}

	// Cell 1: family inet-only filter ending in `then discard` (no inet6 filter).
	// Dynamic IPv6 ND must resolve (ping -6 succeeds after neigh flush) AND IPv6
	// TCP/22 must connect; positive control: unmatched IPv4 TCP/22 is dropped.
	cfg1 := &config.Config{}
	cfg1.System.Lo0FilterInputV4 = "inet-deny"
	cfg1.Firewall.FiltersInet = map[string]*config.FirewallFilter{
		"inet-deny": {Name: "inet-deny", Terms: []*config.FirewallFilterTerm{
			{Name: "allow-https4", Protocols: []string{"tcp"}, DestinationPorts: []string{"443"}, Action: config.FilterActionAccept},
			{Name: "deny-rest4", Action: config.FilterActionDiscard},
		}},
	}
	install(cfg1, "inet-deny", "")
	flushV6Neigh()
	if !pingV6FromPeer() {
		t.Errorf("cell 1: family inet-only discard blocked IPv6 ND/ICMPv6")
	}
	if !dialFromPeer("[fd00:61::1]:22") {
		t.Errorf("cell 1: family inet-only discard blocked IPv6 TCP/22")
	}
	if dialFromPeer("10.0.61.1:22") {
		t.Errorf("cell 1 positive control: unmatched IPv4 TCP/22 was NOT dropped by inet discard")
	}

	// Cell 2a: family inet accept TCP/22 + family inet6 explicit discard.
	// IPv4 TCP/22 must connect; IPv6 TCP/22 must be DROPPED (inet accept must
	// not admit IPv6 ahead of inet6 discard).
	cfg2a := &config.Config{}
	cfg2a.System.Lo0FilterInputV4 = "inet-ssh"
	cfg2a.System.Lo0FilterInputV6 = "inet6-deny"
	cfg2a.Firewall.FiltersInet = map[string]*config.FirewallFilter{
		"inet-ssh": {Name: "inet-ssh", Terms: []*config.FirewallFilterTerm{
			{Name: "allow-ssh4", Protocols: []string{"tcp"}, DestinationPorts: []string{"22"}, Action: config.FilterActionAccept},
			{Name: "deny4", Action: config.FilterActionDiscard},
		}},
	}
	cfg2a.Firewall.FiltersInet6 = map[string]*config.FirewallFilter{
		"inet6-deny": {Name: "inet6-deny", Terms: []*config.FirewallFilterTerm{
			{Name: "allow-nd", ICMPTypes: []int{135, 136}, Action: config.FilterActionAccept},
			{Name: "deny6", Action: config.FilterActionDiscard},
		}},
	}
	install(cfg2a, "inet-ssh", "inet6-deny")
	if !dialFromPeer("10.0.61.1:22") {
		t.Errorf("cell 2a: family inet TCP/22 accept did not admit IPv4 TCP/22")
	}
	if dialFromPeer("[fd00:61::1]:22") {
		t.Errorf("cell 2a: family inet TCP/22 accept leaked and admitted IPv6 TCP/22 ahead of inet6 discard")
	}

	// Cell 2b: family inet accept TCP/22 + family inet6 allowlist (relying on
	// #18728 implicit final discard). IPv6 TCP/22 must still be DROPPED.
	cfg2b := &config.Config{}
	cfg2b.System.Lo0FilterInputV4 = "inet-ssh"
	cfg2b.System.Lo0FilterInputV6 = "inet6-allow-nd"
	cfg2b.Firewall.FiltersInet = cfg2a.Firewall.FiltersInet
	cfg2b.Firewall.FiltersInet6 = map[string]*config.FirewallFilter{
		"inet6-allow-nd": {Name: "inet6-allow-nd", Terms: []*config.FirewallFilterTerm{
			{Name: "allow-nd", ICMPTypes: []int{135, 136}, Action: config.FilterActionAccept},
		}},
	}
	install(cfg2b, "inet-ssh", "inet6-allow-nd")
	if !dialFromPeer("10.0.61.1:22") {
		t.Errorf("cell 2b: family inet TCP/22 accept did not admit IPv4 TCP/22")
	}
	if dialFromPeer("[fd00:61::1]:22") {
		t.Errorf("cell 2b: family inet TCP/22 accept leaked and admitted IPv6 TCP/22 ahead of inet6 implicit discard")
	}

	// Cell 3a: family inet6-only filter ending in `then discard` (no inet filter).
	// IPv4 TCP/22 must connect; positive control: IPv6 TCP/22 is dropped.
	cfg3a := &config.Config{}
	cfg3a.System.Lo0FilterInputV6 = "inet6-deny"
	cfg3a.Firewall.FiltersInet6 = cfg2a.Firewall.FiltersInet6
	install(cfg3a, "", "inet6-deny")
	if !dialFromPeer("10.0.61.1:22") {
		t.Errorf("cell 3a: family inet6-only discard blocked IPv4 TCP/22")
	}
	if dialFromPeer("[fd00:61::1]:22") {
		t.Errorf("cell 3a positive control: unmatched IPv6 TCP/22 was NOT dropped by inet6 discard")
	}

	// Cell 3b: family inet6 accept TCP/22 + family inet explicit discard.
	// IPv6 TCP/22 must connect; IPv4 TCP/22 must be DROPPED.
	cfg3b := &config.Config{}
	cfg3b.System.Lo0FilterInputV4 = "inet-deny"
	cfg3b.System.Lo0FilterInputV6 = "inet6-ssh"
	cfg3b.Firewall.FiltersInet = cfg1.Firewall.FiltersInet
	cfg3b.Firewall.FiltersInet6 = map[string]*config.FirewallFilter{
		"inet6-ssh": {Name: "inet6-ssh", Terms: []*config.FirewallFilterTerm{
			{Name: "allow-nd", ICMPTypes: []int{135, 136}, Action: config.FilterActionAccept},
			{Name: "allow-ssh6", Protocols: []string{"tcp"}, DestinationPorts: []string{"22"}, Action: config.FilterActionAccept},
			{Name: "deny6", Action: config.FilterActionDiscard},
		}},
	}
	install(cfg3b, "inet-deny", "inet6-ssh")
	if !dialFromPeer("[fd00:61::1]:22") {
		t.Errorf("cell 3b: family inet6 TCP/22 accept did not admit IPv6 TCP/22")
	}
	if dialFromPeer("10.0.61.1:22") {
		t.Errorf("cell 3b: family inet6 TCP/22 accept leaked and admitted IPv4 TCP/22")
	}

	if t.Failed() {
		out, _ := exec.Command(findNft(), "list", "table", "inet", xnft.Lo0TableName).CombinedOutput()
		t.Logf("table:\n%s", out)
		return
	}
	fmt.Println("NETNS-CHILD-PASSED-18747")
}

func dialFromPeerNetns(pid, target string) bool {
	c := exec.Command("nsenter", "-t", pid, "-n", os.Args[0], "-test.run", "^TestLo0CrossFamilyIsolationDialHelper18747$", "-test.count=1", "-test.v")
	c.Env = append(os.Environ(), "XPF_LO0_18747_DIAL="+target)
	out, err := c.CombinedOutput()
	return err == nil && strings.Contains(string(out), "--- PASS: TestLo0CrossFamilyIsolationDialHelper18747")
}

func TestLo0CrossFamilyIsolationDialHelper18747(t *testing.T) {
	target := os.Getenv("XPF_LO0_18747_DIAL")
	if target == "" {
		return
	}
	c, err := net.DialTimeout("tcp", target, 500*time.Millisecond)
	if err != nil {
		t.Fatalf("dial %s: %v", target, err)
	}
	_ = c.Close()
}

// #18729: real-kernel proof that an EXPLICIT `term deny-all { then discard; }`
// on both family inet and family inet6 still passes internal RE/cluster
// traffic (iif lo gRPC 127.0.0.1:50051 & [::1]:50051, VRF-enslaved control
// link em0 including dynamic IPv6 ND + TCP heartbeat/sync, and VRF-enslaved
// IPVLAN fabric fab1 including dynamic IPv6 ND), while positive controls
// (external zone port ge-0-0-1 TCP/22 AND co-slaved fxp0 inside the same
// vrf-mgmt) ARE DROPPED.
const lo0ExplicitDenyInternalChild18729 = "XPF_LO0_EXPLICIT_DENY_INTERNAL_CHILD_18729"

func TestLo0ExplicitDenyAllExemptsInternalTrafficOnRealKernel18729(t *testing.T) {
	runLo0RealKernelNetnsTest(t, lo0ExplicitDenyInternalChild18729,
		"TestLo0ExplicitDenyAllExemptsInternalTrafficOnRealKernel18729",
		"NETNS-CHILD-STARTED-18729", "NETNS-CHILD-PASSED-18729",
		lo0ExplicitDenyInternalChild18729Body)
}

func lo0ExplicitDenyInternalChild18729Body(t *testing.T) {
	fmt.Println("NETNS-CHILD-STARTED-18729")
	run := func(name string, args ...string) {
		t.Helper()
		if out, err := exec.Command(name, args...).CombinedOutput(); err != nil {
			t.Fatalf("%s %s: %v: %s", name, strings.Join(args, " "), err, out)
		}
	}
	selfNS, err := os.Readlink("/proc/thread-self/ns/net")
	if err != nil {
		t.Fatalf("read own netns: %v", err)
	}
	peer := func() string {
		t.Helper()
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
	run("ip", "link", "set", "lo", "up")
	run("ip", "link", "add", "vrf-mgmt", "type", "vrf", "table", "999")
	run("ip", "link", "set", "vrf-mgmt", "up")
	// Second routing-instance VRF (`vrf-blue`, table 101) proves multi-VRF
	// self-traffic exemption under explicit `term deny-all` (#18729/#18786).
	run("ip", "link", "add", "vrf-blue", "type", "vrf", "table", "101")
	run("ip", "link", "set", "vrf-blue", "up")

	type link struct {
		dev, peerDev, v4, peerV4, v6, peerV6 string
		vrfMaster                            string
		pid                                  string
		ipvlanParent                         string
	}
	links := map[string]*link{
		"em0":      {dev: "em0", peerDev: "pem0", v4: "10.99.12.2/30", peerV4: "10.99.12.1/30", v6: "fd00:99:12::2/64", peerV6: "fd00:99:12::1/64", vrfMaster: "vrf-mgmt"},
		"fab1":     {dev: "fab1", peerDev: "pfab1", v4: "10.99.13.2/30", peerV4: "10.99.13.1/30", v6: "fd00:99:13:1::2/64", peerV6: "fd00:99:13:1::1/64", vrfMaster: "vrf-mgmt", ipvlanParent: "ge-7-0-0"},
		"fxp0":     {dev: "fxp0", peerDev: "pfxp", v4: "10.136.126.134/24", peerV4: "10.136.126.113/24", v6: "fd00:136::134/64", peerV6: "fd00:136::113/64", vrfMaster: "vrf-mgmt"},
		"ge-0-0-2": {dev: "ge-0-0-2", peerDev: "pblue", v4: "10.200.1.2/24", peerV4: "10.200.1.1/24", v6: "fd00:200:1::2/64", peerV6: "fd00:200:1::1/64", vrfMaster: "vrf-blue"},
		"ge-0-0-1": {dev: "ge-0-0-1", peerDev: "pdata", v4: "10.0.61.1/24", peerV4: "10.0.61.100/24", v6: "fd00:61::1/64", peerV6: "fd00:61::100/64"},
	}
	for _, l := range links {
		l.pid = peer()
		if l.ipvlanParent != "" {
			run("ip", "link", "add", l.ipvlanParent, "type", "veth", "peer", "name", l.peerDev, "netns", l.pid)
			run("ip", "link", "set", l.ipvlanParent, "up")
			run("ip", "link", "add", "link", l.ipvlanParent, "name", l.dev, "type", "ipvlan", "mode", "l2")
		} else {
			run("ip", "link", "add", l.dev, "type", "veth", "peer", "name", l.peerDev, "netns", l.pid)
		}
		if l.vrfMaster != "" {
			run("ip", "link", "set", l.dev, "master", l.vrfMaster)
		}
		run("ip", "addr", "add", l.v4, "dev", l.dev)
		run("ip", "-6", "addr", "add", l.v6, "dev", l.dev, "nodad")
		run("ip", "link", "set", l.dev, "up")
		for _, args := range [][]string{
			{"link", "set", "lo", "up"},
			{"addr", "add", l.peerV4, "dev", l.peerDev},
			{"-6", "addr", "add", l.peerV6, "dev", l.peerDev, "nodad"},
			{"link", "set", l.peerDev, "up"},
		} {
			run("nsenter", append([]string{"-t", l.pid, "-n", "ip"}, args...)...)
		}
	}
	addrOf := func(cidr string) string { return strings.Split(cidr, "/")[0] }
	peerMAC := func(l *link) string {
		t.Helper()
		out, err := exec.Command("nsenter", "-t", l.pid, "-n", "ip", "-o", "link", "show", l.peerDev).CombinedOutput()
		f := strings.Fields(string(out))
		for i := range f {
			if f[i] == "link/ether" && i+1 < len(f) {
				return f[i+1]
			}
		}
		t.Fatalf("peer MAC of %s: %v: %s", l.peerDev, err, out)
		return ""
	}
	// Pin IPv6 neighbors on the non-exempt ports (fxp0, ge-0-0-2, ge-0-0-1) so
	// we measure the deny-all verdict on echo/TCP rather than ND failure. Keep
	// dynamic ND on em0 and fab1 to prove #16861 NDISC passes there too.
	for _, name := range []string{"fxp0", "ge-0-0-2", "ge-0-0-1"} {
		l := links[name]
		ifc, err := net.InterfaceByName(l.dev)
		if err != nil {
			t.Fatalf("%s: %v", l.dev, err)
		}
		run("ip", "-6", "neigh", "replace", addrOf(l.peerV6), "lladdr", peerMAC(l), "dev", l.dev, "nud", "permanent")
		run("nsenter", "-t", l.pid, "-n", "ip", "-6", "neigh", "replace", addrOf(l.v6),
			"lladdr", ifc.HardwareAddr.String(), "dev", l.peerDev, "nud", "permanent")
	}

	// Listeners:
	//  - loopback 127.0.0.1:50051 and [::1]:50051 (gRPC IPC)
	//  - control link em0 in vrf-mgmt TCP/4785 (cluster sync/control)
	//  - external zone port ge-0-0-1 TCP/22 (positive control: MUST be dropped)
	bindVRF := func(dev string) func(network, address string, c syscall.RawConn) error {
		return func(_, _ string, c syscall.RawConn) error {
			var sockErr error
			if err := c.Control(func(fd uintptr) {
				sockErr = unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, dev)
			}); err != nil {
				return err
			}
			return sockErr
		}
	}
	acceptLoop := func(ln net.Listener) {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}
	startListener := func(network, addr, vrf string) net.Listener {
		t.Helper()
		var lc net.ListenConfig
		if vrf != "" {
			lc.Control = bindVRF(vrf)
		}
		ln, err := lc.Listen(context.Background(), network, addr)
		if err != nil {
			t.Fatalf("listen %s %s (vrf=%q): %v", network, addr, vrf, err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		go acceptLoop(ln)
		return ln
	}
	startListener("tcp4", "127.0.0.1:50051", "")
	startListener("tcp6", "[::1]:50051", "")
	startListener("tcp4", "10.99.12.2:4785", "vrf-mgmt")
	startListener("tcp6", "[fd00:99:12::2]:4785", "vrf-mgmt")
	startListener("tcp4", "10.0.61.1:22", "")
	startListener("tcp6", "[fd00:61::1]:22", "")

	// Install EXPLICIT deny-all lo0 filters on BOTH families (catch-all terms,
	// so ImplicitDiscardV4 == false and ImplicitDiscardV6 == false!).
	cfg := &config.Config{}
	cfg.System.Lo0FilterInputV4 = "deny-all"
	cfg.System.Lo0FilterInputV6 = "deny-all6"
	cfg.Firewall.FiltersInet = map[string]*config.FirewallFilter{
		"deny-all": {Name: "deny-all", Terms: []*config.FirewallFilterTerm{
			{Name: "deny-all", Action: config.FilterActionDiscard},
		}},
	}
	cfg.Firewall.FiltersInet6 = map[string]*config.FirewallFilter{
		"deny-all6": {Name: "deny-all6", Terms: []*config.FirewallFilterTerm{
			{Name: "deny-all6", Action: config.FilterActionDiscard},
		}},
	}
	cfg.Chassis.Cluster = &config.ClusterConfig{ControlInterface: "em0"}
	cfg.RoutingInstances = []*config.RoutingInstanceConfig{
		{Name: "blue", InstanceType: "vrf"},
	}
	cfg.Interfaces.Interfaces = map[string]*config.InterfaceConfig{
		"em0":      {Name: "em0", Units: map[int]*config.InterfaceUnit{0: {Number: 0, Addresses: []string{"10.99.12.2/30"}}}},
		"fab1":     {Name: "fab1", FabricMembers: []string{"ge-7/0/0"}},
		"fxp0":     {Name: "fxp0", Units: map[int]*config.InterfaceUnit{0: {Number: 0, DHCP: true}}},
		"ge-0/0/1": {Name: "ge-0/0/1", Units: map[int]*config.InterfaceUnit{0: {Number: 0}}},
		"ge-0/0/2": {Name: "ge-0/0/2", Units: map[int]*config.InterfaceUnit{0: {Number: 0}}},
	}
	spec := toNftLo0Spec(cfg, "deny-all", "deny-all6")
	if spec.ImplicitDiscardV4 || spec.ImplicitDiscardV6 {
		t.Fatalf("fixture: explicit deny-all must not rely on implicit discard: %+v", spec)
	}
	if _, err := xnft.NewNetlinkInstaller().InstallLo0(spec); err != nil {
		t.Fatalf("InstallLo0: %v", err)
	}

	dialFromPeer := func(pid, target string) bool {
		return dialFromPeerNetns(pid, target)
	}
	pingFromPeer := func(l *link, v6 bool) bool {
		args := []string{"-t", l.pid, "-n", "ping", "-c", "2", "-W", "1", "-I", addrOf(l.peerV4)}
		addr := addrOf(l.v4)
		if v6 {
			args = []string{"-t", l.pid, "-n", "ping", "-6", "-c", "2", "-W", "1", "-I", addrOf(l.peerV6)}
			addr = addrOf(l.v6)
		}
		return exec.Command("nsenter", append(args, addr)...).Run() == nil
	}

	// 1. iif lo (local gRPC on 127.0.0.1:50051 and [::1]:50051) MUST PASS.
	for _, target := range []string{"127.0.0.1:50051", "[::1]:50051"} {
		c, err := net.DialTimeout("tcp", target, 500*time.Millisecond)
		if err != nil {
			t.Errorf("iif lo TCP to %s dropped by explicit deny-all: %v", target, err)
			continue
		}
		_ = c.Close()
	}

	// 2. VRF-enslaved control link (em0) and IPVLAN fabric (fab1) MUST PASS
	//    on both IPv4 and IPv6 (with dynamic ND), plus TCP sync on em0.
	for _, dev := range []string{"em0", "fab1"} {
		for _, v6 := range []bool{false, true} {
			if !pingFromPeer(links[dev], v6) {
				t.Errorf("VRF-enslaved internal link %s v6=%v dropped by explicit deny-all", dev, v6)
			}
		}
	}
	if !dialFromPeer(links["em0"].pid, "10.99.12.2:4785") {
		t.Errorf("VRF-enslaved control link em0 IPv4 TCP/4785 dropped by explicit deny-all")
	}
	if !dialFromPeer(links["em0"].pid, "[fd00:99:12::2]:4785") {
		t.Errorf("VRF-enslaved control link em0 IPv6 TCP/4785 dropped by explicit deny-all")
	}

	// 3. Positive control: external zone port ge-0-0-1 TCP/22 MUST BE DROPPED.
	if dialFromPeer(links["ge-0-0-1"].pid, "10.0.61.1:22") {
		t.Errorf("positive control failed: external ge-0-0-1 IPv4 TCP/22 was NOT dropped by explicit deny-all")
	}
	if dialFromPeer(links["ge-0-0-1"].pid, "[fd00:61::1]:22") {
		t.Errorf("positive control failed: external ge-0-0-1 IPv6 TCP/22 was NOT dropped by explicit deny-all")
	}

	// 4. Locally generated VRF self-traffic (BOTH IPv4 and IPv6: ping, TCP,
	//    and UDP) MUST PASS under explicit `term deny-all` in BOTH `vrf-mgmt`
	//    (own fxp0) AND routing-instance `vrf-blue` (own ge-0-0-2).
	localPingVRF := func(vrf, addr string, v6 bool) bool {
		args := []string{"-c", "2", "-W", "1", "-I", vrf}
		if v6 {
			args = append([]string{"-6"}, args...)
		}
		return exec.Command("ping", append(args, addr)...).Run() == nil
	}
	localTCPVRF6 := func(vrf, addr string) error {
		lc := net.ListenConfig{Control: bindVRF(vrf)}
		ln, err := lc.Listen(context.Background(), "tcp6", net.JoinHostPort(addr, "0"))
		if err != nil {
			return err
		}
		defer ln.Close()
		srvErr := make(chan error, 1)
		go func() {
			c, err := ln.Accept()
			if err != nil {
				srvErr <- err
				return
			}
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(2 * time.Second))
			buf := make([]byte, 4)
			if _, err := io.ReadFull(c, buf); err != nil {
				srvErr <- err
				return
			}
			_, err = c.Write([]byte("pong"))
			srvErr <- err
		}()
		dialer := net.Dialer{Timeout: 2 * time.Second, Control: bindVRF(vrf)}
		c, err := dialer.Dial("tcp6", ln.Addr().String())
		if err != nil {
			return err
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := c.Write([]byte("ping")); err != nil {
			return err
		}
		reply := make([]byte, 4)
		if _, err := io.ReadFull(c, reply); err != nil {
			return err
		}
		if string(reply) != "pong" {
			return fmt.Errorf("reply=%q", reply)
		}
		return <-srvErr
	}
	localUDPVRF6 := func(vrf, addr string) error {
		lc := net.ListenConfig{Control: bindVRF(vrf)}
		pc, err := lc.ListenPacket(context.Background(), "udp6", net.JoinHostPort(addr, "0"))
		if err != nil {
			return err
		}
		defer pc.Close()
		srvErr := make(chan error, 1)
		go func() {
			_ = pc.SetDeadline(time.Now().Add(2 * time.Second))
			buf := make([]byte, 16)
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				srvErr <- err
				return
			}
			_, err = pc.WriteTo(buf[:n], from)
			srvErr <- err
		}()
		dialer := net.Dialer{Timeout: 2 * time.Second, Control: bindVRF(vrf)}
		c, err := dialer.Dial("udp6", pc.LocalAddr().String())
		if err != nil {
			return err
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := c.Write([]byte("udp6")); err != nil {
			return err
		}
		reply := make([]byte, 16)
		n, err := c.Read(reply)
		if err != nil {
			return err
		}
		if string(reply[:n]) != "udp6" {
			return fmt.Errorf("reply=%q", reply[:n])
		}
		return <-srvErr
	}
	for _, tc := range []struct {
		vrf, dev string
	}{
		{"vrf-mgmt", "fxp0"},
		{"vrf-blue", "ge-0-0-2"},
	} {
		l := links[tc.dev]
		if !localPingVRF(tc.vrf, addrOf(l.v4), false) {
			t.Errorf("local IPv4 self-traffic in %s to own %s dropped by explicit deny-all", tc.vrf, tc.dev)
		}
		if !localPingVRF(tc.vrf, addrOf(l.v6), true) {
			t.Errorf("local IPv6 ping self-traffic in %s to own %s dropped by explicit deny-all", tc.vrf, tc.dev)
		}
		if err := localTCPVRF6(tc.vrf, addrOf(l.v6)); err != nil {
			t.Errorf("local IPv6 TCP self-traffic in %s to own %s dropped by explicit deny-all: %v", tc.vrf, tc.dev, err)
		}
		if err := localUDPVRF6(tc.vrf, addrOf(l.v6)); err != nil {
			t.Errorf("local IPv6 UDP self-traffic in %s to own %s dropped by explicit deny-all: %v", tc.vrf, tc.dev, err)
		}
	}

	// 5. Positive control: wire traffic arriving on co-slaved fxp0 (vrf-mgmt)
	//    and ge-0-0-2 (vrf-blue) MUST BE DROPPED, proving VRF-slave and
	//    VRF-local exemptions never admit wire traffic on non-internal ports.
	for _, dev := range []string{"fxp0", "ge-0-0-2"} {
		for _, v6 := range []bool{false, true} {
			if pingFromPeer(links[dev], v6) {
				t.Errorf("positive control failed: wire traffic on %s v6=%v was NOT dropped by explicit deny-all", dev, v6)
			}
		}
	}

	if t.Failed() {
		out, _ := exec.Command(findNft(), "list", "table", "inet", xnft.Lo0TableName).CombinedOutput()
		t.Logf("table:\n%s", out)
		return
	}
	fmt.Println("NETNS-CHILD-PASSED-18729")
}
