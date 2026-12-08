//go:build linux

package logging

import (
	"bytes"
	"fmt"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"

	"github.com/psaab/xpf/internal/testguard"
)

const netnsChildEnv19375 = "XPF_LOGGING_UDP_REDIAL_NETNS_19375"

// TestUDPSyslogRedialRenumberingNetns19375 verifies UDP SyslogClient re-dial
// recovery against the real Linux kernel inside isolated network namespaces:
//
//  1. IPv4 egress source renumbering (10.193.0.1/24 -> 10.193.0.2/24 on the
//     client veth): healthy writes keep the exact same socket/local port (zero
//     churn); after deleting 10.193.0.1/24 and adding 10.193.0.2/24, both
//     Send() and SendBinary() re-dial and deliver to the collector in the peer
//     namespace from 10.193.0.2.
//  2. IPv6 egress source renumbering (fd00:193::1/64 -> fd00:193::2/64 on the
//     client veth): even when Linux permits connected UDPv6 writes from a
//     removed address without returning an errno, the stale-source canary
//     re-dials and delivers from fd00:193::2.
func TestUDPSyslogRedialRenumberingNetns19375(t *testing.T) {
	if os.Getenv(netnsChildEnv19375) == "1" {
		runUDPSyslogRedialNetnsChild19375(t)
		return
	}
	cmd := testguard.ReexecCommand(t, "unshare", append(testguard.UnshareFlags("-rn"), os.Args[0],
		"-test.run", "^TestUDPSyslogRedialRenumberingNetns19375$", "-test.count=1", "-test.v")...)
	cmd.Env = append(os.Environ(), netnsChildEnv19375+"=1")
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "NETNS-CHILD-PASSED-19375") {
		t.Fatalf("netns child failed (%v):\n%s", err, out)
	}
}

func createPeerNetns19375(t *testing.T) netns.NsHandle {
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

func addAddrNoDAD19375(t *testing.T, link netlink.Link, cidr string) {
	t.Helper()
	addr, err := netlink.ParseAddr(cidr)
	if err != nil {
		t.Fatalf("ParseAddr(%s): %v", cidr, err)
	}
	if addr.IP.To4() == nil {
		addr.Flags |= unix.IFA_F_NODAD
	}
	if err := netlink.AddrAdd(link, addr); err != nil {
		t.Fatalf("AddrAdd(%s, %s): %v", link.Attrs().Name, cidr, err)
	}
}

func delAddr19375(t *testing.T, link netlink.Link, cidr string) {
	t.Helper()
	addr, err := netlink.ParseAddr(cidr)
	if err != nil {
		t.Fatalf("ParseAddr(%s): %v", cidr, err)
	}
	if err := netlink.AddrDel(link, addr); err != nil {
		t.Fatalf("AddrDel(%s, %s): %v", link.Attrs().Name, cidr, err)
	}
}

func readUDPPacket19375(t *testing.T, pc net.PacketConn, timeout time.Duration) (string, string) {
	t.Helper()
	if err := pc.SetReadDeadline(time.Now().Add(timeout)); err != nil {
		t.Fatalf("SetReadDeadline: %v", err)
	}
	buf := make([]byte, 2048)
	n, raddr, err := pc.ReadFrom(buf)
	if err != nil {
		t.Fatalf("collector ReadFrom: %v", err)
	}
	host, _, err := net.SplitHostPort(raddr.String())
	if err != nil {
		t.Fatalf("SplitHostPort(%s): %v", raddr, err)
	}
	return host, string(buf[:n])
}

func runUDPSyslogRedialNetnsChild19375(t *testing.T) {
	// Bring up loopback in client netns.
	lo, err := netlink.LinkByName("lo")
	if err != nil {
		t.Fatalf("LinkByName(lo): %v", err)
	}
	if err := netlink.LinkSetUp(lo); err != nil {
		t.Fatalf("LinkSetUp(lo): %v", err)
	}

	collectorNS := createPeerNetns19375(t)

	// Create veth pair: veth-cli (client netns) <-> veth-col (collector netns).
	veth := &netlink.Veth{
		LinkAttrs: netlink.LinkAttrs{Name: "veth-cli"},
		PeerName:  "veth-col",
	}
	if err := netlink.LinkAdd(veth); err != nil {
		t.Fatalf("LinkAdd: %v", err)
	}
	cliLink, err := netlink.LinkByName("veth-cli")
	if err != nil {
		t.Fatalf("LinkByName(veth-cli): %v", err)
	}
	colLink, err := netlink.LinkByName("veth-col")
	if err != nil {
		t.Fatalf("LinkByName(veth-col): %v", err)
	}
	if err := netlink.LinkSetNsFd(colLink, int(collectorNS)); err != nil {
		t.Fatalf("LinkSetNsFd(veth-col): %v", err)
	}

	// Configure client veth addresses (v4 + v6).
	addAddrNoDAD19375(t, cliLink, "10.193.0.1/24")
	addAddrNoDAD19375(t, cliLink, "fd00:193::1/64")
	if err := netlink.LinkSetUp(cliLink); err != nil {
		t.Fatalf("LinkSetUp(veth-cli): %v", err)
	}

	// Configure collector netns addresses and open real UDP listeners.
	var colV4, colV6 net.PacketConn
	if err := testguard.InNetns(collectorNS, func() error {
		colLo, err := netlink.LinkByName("lo")
		if err != nil {
			return err
		}
		if err := netlink.LinkSetUp(colLo); err != nil {
			return err
		}
		link, err := netlink.LinkByName("veth-col")
		if err != nil {
			return err
		}
		for _, cidr := range []string{"10.193.0.10/24", "fd00:193::10/64"} {
			addr, err := netlink.ParseAddr(cidr)
			if err != nil {
				return err
			}
			if addr.IP.To4() == nil {
				addr.Flags |= unix.IFA_F_NODAD
			}
			if err := netlink.AddrAdd(link, addr); err != nil {
				return err
			}
		}
		if err := netlink.LinkSetUp(link); err != nil {
			return err
		}
		colV4, err = net.ListenPacket("udp4", "10.193.0.10:5140")
		if err != nil {
			return fmt.Errorf("listen udp4: %w", err)
		}
		colV6, err = net.ListenPacket("udp6", "[fd00:193::10]:5141")
		if err != nil {
			_ = colV4.Close()
			return fmt.Errorf("listen udp6: %w", err)
		}
		return nil
	}); err != nil {
		t.Fatalf("setup collectorNS: %v", err)
	}
	t.Cleanup(func() {
		_ = colV4.Close()
		_ = colV6.Close()
	})

	// ---- Leg 1: Real Linux IPv4 egress source renumbering ----
	cli4, err := NewSyslogClient("10.193.0.10", 5140)
	if err != nil {
		t.Fatalf("NewSyslogClient(v4): %v", err)
	}
	t.Cleanup(func() { _ = cli4.Close() })

	initialLocal4 := cli4.loadConn().LocalAddr().String()
	for i := 0; i < 3; i++ {
		msg := fmt.Sprintf("v4-before-%d", i)
		if err := cli4.Send(SyslogInfo, msg); err != nil {
			t.Fatalf("v4 healthy Send %d: %v", i, err)
		}
		srcIP, payload := readUDPPacket19375(t, colV4, 2*time.Second)
		if srcIP != "10.193.0.1" || !strings.Contains(payload, msg) {
			t.Fatalf("v4 healthy pkt %d: src=%s payload=%q, want 10.193.0.1 + %q", i, srcIP, payload, msg)
		}
	}
	// Verify ZERO socket churn on healthy writes.
	if got := cli4.loadConn().LocalAddr().String(); got != initialLocal4 {
		t.Fatalf("healthy v4 socket churned: local %s -> %s", initialLocal4, got)
	}

	// Renumber client egress IPv4: delete 10.193.0.1/24, add 10.193.0.2/24.
	delAddr19375(t, cliLink, "10.193.0.1/24")
	addAddrNoDAD19375(t, cliLink, "10.193.0.2/24")

	// Send text syslog record: must re-dial on Linux kernel EINVAL and deliver from 10.193.0.2!
	if err := cli4.Send(SyslogInfo, "v4-after-renumber"); err != nil {
		t.Fatalf("v4 Send after renumber failed: %v", err)
	}
	srcIP, payload := readUDPPacket19375(t, colV4, 2*time.Second)
	if srcIP != "10.193.0.2" || !strings.Contains(payload, "v4-after-renumber") {
		t.Fatalf("v4 post-renumber text: src=%s payload=%q, want 10.193.0.2 + v4-after-renumber", srcIP, payload)
	}
	t.Logf("IPv4 renumber recovered: %s -> %s", initialLocal4, cli4.loadConn().LocalAddr().String())

	// Also verify SendBinary works after another IPv4 renumber (10.193.0.2 -> 10.193.0.3).
	delAddr19375(t, cliLink, "10.193.0.2/24")
	addAddrNoDAD19375(t, cliLink, "10.193.0.3/24")
	binPayload := []byte("BIN-19375-RENUMBER")
	if err := cli4.SendBinary(binPayload); err != nil {
		t.Fatalf("v4 SendBinary after renumber failed: %v", err)
	}
	srcIP, raw := readUDPPacket19375(t, colV4, 2*time.Second)
	if srcIP != "10.193.0.3" || !bytes.Equal([]byte(raw), binPayload) {
		t.Fatalf("v4 post-renumber binary: src=%s payload=%q, want 10.193.0.3 + %q", srcIP, raw, binPayload)
	}

	// ---- Leg 2: Real Linux IPv6 egress source renumbering ----
	cli6, err := NewSyslogClient("fd00:193::10", 5141)
	if err != nil {
		t.Fatalf("NewSyslogClient(v6): %v", err)
	}
	t.Cleanup(func() { _ = cli6.Close() })

	if err := cli6.Send(SyslogInfo, "v6-before-renumber"); err != nil {
		t.Fatalf("v6 healthy Send: %v", err)
	}
	srcIP6, payload6 := readUDPPacket19375(t, colV6, 2*time.Second)
	if srcIP6 != "fd00:193::1" || !strings.Contains(payload6, "v6-before-renumber") {
		t.Fatalf("v6 healthy pkt: src=%s payload=%q, want fd00:193::1", srcIP6, payload6)
	}

	// Renumber client egress IPv6: delete fd00:193::1/64, add fd00:193::2/64.
	delAddr19375(t, cliLink, "fd00:193::1/64")
	addAddrNoDAD19375(t, cliLink, "fd00:193::2/64")

	// Backdate udpLastSourceCheck past udpSourceCheckInterval so even if Linux
	// IPv6 connected UDP silently succeeds on Write without returning an errno,
	// the stale-source canary detects fd00:193::1 is gone and re-dials onto
	// fd00:193::2 without needing a wall-clock sleep.
	cli6.mu.Lock()
	cli6.udpLastSourceCheck = time.Now().Add(-udpSourceCheckInterval - time.Second)
	cli6.mu.Unlock()
	if err := cli6.Send(SyslogInfo, "v6-after-renumber"); err != nil {
		t.Fatalf("v6 Send after renumber failed: %v", err)
	}
	srcIP6, payload6 = readUDPPacket19375(t, colV6, 2*time.Second)
	if srcIP6 != "fd00:193::2" || !strings.Contains(payload6, "v6-after-renumber") {
		t.Fatalf("v6 post-renumber: src=%s payload=%q, want fd00:193::2 + v6-after-renumber", srcIP6, payload6)
	}
	t.Logf("IPv6 renumber recovered onto %s", cli6.loadConn().LocalAddr().String())

	fmt.Println("NETNS-CHILD-PASSED-19375")
}
