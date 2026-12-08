package snmp

import (
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/psaab/xpf/pkg/config"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"

	"github.com/psaab/xpf/internal/testguard"
)

// TestSNMPInbandPollWithManagementVRF16781 is the #16781/#19338 defect cell:
// with fxp0 configured (so the agent sets vrf-mgmt), BOTH in-band polls AND
// in-band link traps admitted/routed on a data zone (trust0) must work from
// the in-band address while the #11427 management-VRF poll and trap leg on
// fxp0 keeps working — including when vrf-mgmt carries a default route
// (0.0.0.0/0 or ::/0) that must not silently hijack an in-band trap target.
//
// RED pre-#16781: the only listener was SO_BINDTODEVICE-pinned to vrf-mgmt, so
// the in-band manager's GET to trust0 timed out.
// RED pre-#19338: every trap (and v1 agent-addr lookup) was unconditionally
// SO_BINDTODEVICE-pinned to vrf-mgmt, so an in-band trap receiver on trust0
// never received traps (failing ENETUNREACH without a vrf-mgmt default route,
// or silently misrouted out fxp0 with a vrf-mgmt default route).
// The IPv6 in-band subtests (#17800, #19338) exercise dual-stack polling and
// IPv6 trap delivery.
func TestSNMPInbandPollWithManagementVRF16781(t *testing.T) {
	if os.Getenv("XPF_SNMP_INBAND_CHILD_16781") != "1" {
		mgmtNS, inbandNS, mgmtConn, inbandConn, inband6Conn := snmpInbandFixture16781(t)
		defer mgmtNS.Close()
		defer inbandNS.Close()
		defer mgmtConn.Close()
		defer inbandConn.Close()
		if inband6Conn != nil {
			defer inband6Conn.Close()
		}

		if err := os.WriteFile("/proc/sys/net/ipv4/udp_l3mdev_accept", []byte("1"), 0644); err != nil {
			t.Skipf("cannot enable UDP VRF receive acceptance in the private netns: %v", err)
		}
		mgmtFile, err := mgmtConn.File()
		if err != nil {
			t.Fatalf("duplicate mgmt manager socket: %v", err)
		}
		defer mgmtFile.Close()
		inbandFile, err := inbandConn.File()
		if err != nil {
			t.Fatalf("duplicate inband manager socket: %v", err)
		}
		defer inbandFile.Close()
		extraFiles := []*os.File{mgmtFile, inbandFile}
		childEnv := make([]string, 0, len(os.Environ())+2)
		for _, entry := range os.Environ() {
			if !strings.HasPrefix(entry, "XPF_SNMP_INBAND_CHILD_16781=") &&
				!strings.HasPrefix(entry, "XPF_SNMP_INBAND_IPV6_CHILD_17800=") {
				childEnv = append(childEnv, entry)
			}
		}
		childEnv = append(childEnv, "XPF_SNMP_INBAND_CHILD_16781=1")
		if inband6Conn != nil {
			inband6File, err := inband6Conn.File()
			if err != nil {
				t.Logf("IPv6 in-band cell unavailable: duplicate manager socket: %v", err)
			} else {
				defer inband6File.Close()
				extraFiles = append(extraFiles, inband6File)
				childEnv = append(childEnv, "XPF_SNMP_INBAND_IPV6_CHILD_17800=1")
			}
		}
		cmd := exec.Command(os.Args[0], "-test.run=^TestSNMPInbandPollWithManagementVRF16781$", "-test.v")
		cmd.Env = childEnv
		cmd.ExtraFiles = extraFiles
		output, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("isolated SNMP in-band scenario failed: %v\n%s", err, output)
		}
		t.Logf("isolated SNMP in-band scenario:\n%s", output)
		return
	}

	adopt := func(fd uintptr, name string) *net.UDPConn {
		f := os.NewFile(fd, name)
		if f == nil {
			t.Fatalf("%s socket was not passed to isolated child", name)
		}
		pc, err := net.FilePacketConn(f)
		_ = f.Close()
		if err != nil {
			t.Fatalf("adopt %s socket: %v", name, err)
		}
		conn, ok := pc.(*net.UDPConn)
		if !ok {
			pc.Close()
			t.Fatalf("%s socket type = %T, want *net.UDPConn", name, pc)
		}
		t.Cleanup(func() { conn.Close() })
		return conn
	}
	mgmtConn := adopt(3, "mgmt-manager-udp")
	inbandConn := adopt(4, "inband-manager-udp")
	var inband6Conn *net.UDPConn
	if os.Getenv("XPF_SNMP_INBAND_IPV6_CHILD_17800") == "1" {
		inband6Conn = adopt(5, "inband-manager-udp6")
	}

	agent := NewAgentWithPaths(&config.SNMPConfig{
		Communities: map[string]*config.SNMPCommunity{
			"public": {Name: "public", Authorization: "read-only"},
		},
	}, filepath.Join(t.TempDir(), "engineboots"), filepath.Join(t.TempDir(), "engine-id"))
	agent.SetVRFDevice(config.ManagementVRFDeviceName)
	if err := agent.Bind(context.Background()); err != nil {
		t.Fatalf("bind SNMP agent: %v", err)
	}
	t.Cleanup(agent.Stop)
	go agent.Serve()

	poll := func(t *testing.T, conn *net.UDPConn, serverIP string) {
		t.Helper()
		server := &net.UDPAddr{IP: net.ParseIP(serverIP), Port: 161}
		// Several polls: with SO_REUSEPORT in play a single datagram could
		// in principle land on either socket; every poll must be answered.
		for i := range 3 {
			if err := conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
				t.Fatal(err)
			}
			req := buildV2cGetRequest("public", 16781+i, oidSysDescr)
			if _, err := conn.WriteToUDP(req, server); err != nil {
				t.Fatalf("send poll %d to %s: %v", i, serverIP, err)
			}
			buf := make([]byte, maxPacketSize)
			n, peer, err := conn.ReadFromUDP(buf)
			if err != nil {
				t.Fatalf("poll %d to %s was not answered: %v", i, serverIP, err)
			}
			if n == 0 || !peer.IP.Equal(server.IP) {
				t.Fatalf("poll %d reply peer/source = %v with %d bytes, want %s with a non-empty reply", i, peer, n, server.IP)
			}
		}
	}

	t.Run("management poll still answered via vrf-mgmt", func(t *testing.T) {
		poll(t, mgmtConn, "192.0.2.1")
	})
	t.Run("in-band poll answered from trust address", func(t *testing.T) {
		poll(t, inbandConn, "198.51.100.1")
	})
	t.Run("in-band IPv6 source pinned to trust address #17800", func(t *testing.T) {
		if inband6Conn == nil {
			t.Skip("IPv6 in-band fixture setup is unavailable")
		}
		poll(t, inband6Conn, "2001:db8:178::1")
	})

	// #19338: trap delivery (v1 + v2c, including SNMPv1 agent-addr) must reach
	// BOTH the management-VRF receiver on fxp0 and the in-band receivers on
	// trust0 via the real async trap worker, even when vrf-mgmt or main also
	// carries a default route.
	mgmtTarget := mgmtConn.LocalAddr().String()
	inbandTarget := inbandConn.LocalAddr().String()
	targets := []string{mgmtTarget, inbandTarget}
	if inband6Conn != nil {
		targets = append(targets, inband6Conn.LocalAddr().String())
	}
	agent.UpdateConfig(&config.SNMPConfig{
		Communities: map[string]*config.SNMPCommunity{
			"public": {Name: "public", Authorization: "read-only"},
		},
		TrapGroups: map[string]*config.SNMPTrapGroup{
			"traps19338": {
				Name:    "traps19338",
				Targets: targets,
				Version: "all",
			},
		},
	})

	readPair := func(t *testing.T, conn *net.UDPConn, wantSrc string, wantV1AgentAddr string) {
		t.Helper()
		wantIP := net.ParseIP(wantSrc)
		var sawV1, sawV2 bool
		for range 2 {
			if err := conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, maxPacketSize)
			n, peer, err := conn.ReadFromUDP(buf)
			if err != nil {
				t.Fatalf("expected trap from %s (sawV1=%v sawV2=%v): %v", wantSrc, sawV1, sawV2, err)
			}
			if !peer.IP.Equal(wantIP) {
				t.Fatalf("trap UDP source = %v, want %s", peer, wantSrc)
			}
			msg, ok := berFind9123(t, buf[:n], tagSequence)
			if !ok {
				t.Fatalf("received non-SNMP packet (%d bytes) from %v", n, peer)
			}
			if _, ok := berFind9123(t, msg, pduSNMPv1Trap); ok {
				sawV1 = true
				if wantV1AgentAddr != "" {
					if got := decodeAgentAddr9123(t, buf[:n]); !got.Equal(net.ParseIP(wantV1AgentAddr)) {
						t.Fatalf("v1 agent-addr = %v, want %s", got, wantV1AgentAddr)
					}
				}
			} else if _, ok := berFind9123(t, msg, pduSNMPv2Trap); ok {
				sawV2 = true
			} else {
				t.Fatalf("unexpected SNMP PDU type from %v", peer)
			}
		}
		if !sawV1 || !sawV2 {
			t.Fatalf("expected both v1 and v2c traps from %s, got sawV1=%v sawV2=%v", wantSrc, sawV1, sawV2)
		}
	}

	assertTrapsDelivered := func(t *testing.T, ifindex int, ifname string) {
		t.Helper()
		agent.NotifyLinkUp(ifindex, ifname, true)
		readPair(t, mgmtConn, "192.0.2.1", "192.0.2.1")
		readPair(t, inbandConn, "198.51.100.1", "198.51.100.1")
		if inband6Conn != nil {
			readPair(t, inband6Conn, "2001:db8:178::1", "0.0.0.0")
		}
	}

	t.Run("traps reach both fxp0 management-VRF and trust0 in-band receivers #19338", func(t *testing.T) {
		// With the #9819 l3mdev unreachable terminator active and no vrf-mgmt
		// default route, forcing the in-band target through vrf-mgmt must fail
		// ENETUNREACH — proving the fixture genuinely isolates vrf-mgmt.
		if err := sendTrapOnVRF(inbandTarget, []byte{0x30, 0x00}, config.ManagementVRFDeviceName); err == nil {
			t.Fatal("expected vrf-mgmt-pinned send to in-band target to fail without vrf-mgmt default (#9819 isolation)")
		}

		// Live-kernel RFC 4007 zone lookup (name + numeric ifindex) and
		// non-bypass for global IPv6 with a bogus %zone suffix (#19338).
		fxp0, err := netlink.LinkByName("fxp0")
		if err != nil {
			t.Fatalf("find fxp0: %v", err)
		}
		trust0, err := netlink.LinkByName("trust0")
		if err != nil {
			t.Fatalf("find trust0: %v", err)
		}
		vrfLink, err := netlink.LinkByName(config.ManagementVRFDeviceName)
		if err != nil {
			t.Fatalf("find %s: %v", config.ManagementVRFDeviceName, err)
		}
		fxp0Idx := strconv.Itoa(fxp0.Attrs().Index)
		trust0Idx := strconv.Itoa(trust0.Attrs().Index)
		vrfIdx := strconv.Itoa(vrfLink.Attrs().Index)
		for _, z := range []string{"fxp0", fxp0Idx, config.ManagementVRFDeviceName, vrfIdx} {
			if !lookupTrapZoneVRFMatchOS(z, config.ManagementVRFDeviceName) {
				t.Fatalf("lookupTrapZoneVRFMatchOS(%q, %q) = false, want true", z, config.ManagementVRFDeviceName)
			}
		}
		for _, z := range []string{"trust0", trust0Idx} {
			if lookupTrapZoneVRFMatchOS(z, config.ManagementVRFDeviceName) {
				t.Fatalf("lookupTrapZoneVRFMatchOS(%q, %q) = true, want false", z, config.ManagementVRFDeviceName)
			}
		}
		for _, tc := range []struct {
			target  string
			wantDev string
		}{
			{"[fe80::2%fxp0]:162", config.ManagementVRFDeviceName},
			{"[fe80::2%" + fxp0Idx + "]:162", config.ManagementVRFDeviceName},
			{"[fe80::2%trust0]:162", ""},
			{"[fe80::2%" + trust0Idx + "]:162", ""},
		} {
			if _, dev, err := resolveTrapTargetAndDevice(tc.target, config.ManagementVRFDeviceName); err != nil || dev != tc.wantDev {
				t.Fatalf("resolveTrapTargetAndDevice(%q) = (%q, %v), want (%q, nil)", tc.target, dev, err, tc.wantDev)
			}
		}
		if inband6Conn != nil {
			for _, target := range []string{"[2001:db8:192::2]:162", "[2001:db8:192::2%trust0]:162"} {
				if _, dev, err := resolveTrapTargetAndDevice(target, config.ManagementVRFDeviceName); err != nil || dev != config.ManagementVRFDeviceName {
					t.Fatalf("vrf-mgmt IPv6 target %q = (%q, %v), want (%q, nil)", target, dev, err, config.ManagementVRFDeviceName)
				}
			}
		}

		assertTrapsDelivered(t, 11, "trust0")
	})

	t.Run("in-band trap beats vrf-mgmt default route without silent misroute #19338", func(t *testing.T) {
		fxp0, err := netlink.LinkByName("fxp0")
		if err != nil {
			t.Fatalf("find fxp0: %v", err)
		}
		vrfDefault := &netlink.Route{
			LinkIndex: fxp0.Attrs().Index,
			Gw:        net.ParseIP("192.0.2.2"),
			Table:     config.ManagementVRFTableID,
		}
		if err := netlink.RouteAdd(vrfDefault); err != nil {
			t.Fatalf("add vrf-mgmt IPv4 default route: %v", err)
		}
		defer func() { _ = netlink.RouteDel(vrfDefault) }()

		var vrfDefault6 *netlink.Route
		if inband6Conn != nil {
			_, dst6, _ := net.ParseCIDR("::/0")
			vrfDefault6 = &netlink.Route{
				LinkIndex: fxp0.Attrs().Index,
				Dst:       dst6,
				Gw:        net.ParseIP("2001:db8:192::2"),
				Table:     config.ManagementVRFTableID,
			}
			if err := netlink.RouteAdd(vrfDefault6); err != nil {
				t.Fatalf("add vrf-mgmt IPv6 default route: %v", err)
			}
			defer func() { _ = netlink.RouteDel(vrfDefault6) }()

			// Live-kernel IPv6 vrf-mgmt selection: connected mgmt subnet and
			// off-subnet destination use vrf-mgmt while in-band /64 uses main.
			for _, target := range []string{"[2001:db8:192::2]:162", "[2001:db8:203::50]:162"} {
				if _, dev, err := resolveTrapTargetAndDevice(target, config.ManagementVRFDeviceName); err != nil || dev != config.ManagementVRFDeviceName {
					t.Fatalf("IPv6 target %q with vrf-mgmt default = (%q, %v), want (%q, nil)", target, dev, err, config.ManagementVRFDeviceName)
				}
			}
			if _, dev, err := resolveTrapTargetAndDevice("[2001:db8:178::2]:162", config.ManagementVRFDeviceName); err != nil || dev != "" {
				t.Fatalf("in-band IPv6 /64 vs vrf-mgmt default = (%q, %v), want (\"\", nil)", dev, err)
			}
		}

		// Off-subnet target with only vrf-mgmt default selects vrf-mgmt.
		if _, dev, err := resolveTrapTargetAndDevice("203.0.113.50:162", config.ManagementVRFDeviceName); err != nil || dev != config.ManagementVRFDeviceName {
			t.Fatalf("off-subnet target with only vrf-mgmt default = (%q, %v), want (%q, nil)", dev, err, config.ManagementVRFDeviceName)
		}

		assertTrapsDelivered(t, 12, "trust0")
	})

	t.Run("management-VRF trap beats main default route #19338", func(t *testing.T) {
		trust0, err := netlink.LinkByName("trust0")
		if err != nil {
			t.Fatalf("find trust0: %v", err)
		}
		mainDefault := &netlink.Route{
			LinkIndex: trust0.Attrs().Index,
			Gw:        net.ParseIP("198.51.100.2"),
			Table:     unix.RT_TABLE_MAIN,
		}
		if err := netlink.RouteAdd(mainDefault); err != nil {
			t.Fatalf("add main IPv4 default route: %v", err)
		}
		defer func() { _ = netlink.RouteDel(mainDefault) }()

		// Remote in-band target with only main default selects main ("").
		if _, dev, err := resolveTrapTargetAndDevice("203.0.113.50:162", config.ManagementVRFDeviceName); err != nil || dev != "" {
			t.Fatalf("remote in-band target with only main default = (%q, %v), want (\"\", nil)", dev, err)
		}

		// Live-netns fail-closed check (#19338): when vrfDevice is missing or
		// resolves to a non-VRF link while main has a default route, lookup
		// must fail closed on vrfDevice rather than falling open to main ("").
		for _, badVRF := range []string{"vrf-missing-19338", "trust0"} {
			mainCand, vrfCand := lookupTrapRoutesOS(net.ParseIP("203.0.113.50"), badVRF)
			if mainCand.reachable || vrfCand.reachable {
				t.Fatalf("lookupTrapRoutesOS(badVRF=%q) = (%+v, %+v), want both unreachable", badVRF, mainCand, vrfCand)
			}
			if _, dev, err := resolveTrapTargetAndDevice("203.0.113.50:162", badVRF); err != nil || dev != badVRF {
				t.Fatalf("resolveTrapTargetAndDevice(badVRF=%q) with main default = (%q, %v), want (%q, nil)", badVRF, dev, err, badVRF)
			}
		}

		assertTrapsDelivered(t, 13, "fxp0")
	})

	// Stop joins the trap worker so TrapStats observes all completed sends
	// with zero sleeps and verifies exact delivery accounting (0 dropped).
	agent.Stop()
	enq, sent, dropped := agent.TrapStats()
	wantTraps := uint64(3 * len(targets) * 2) // 3 events x targets x (v1+v2c)
	if enq != wantTraps || sent != wantTraps || dropped != 0 {
		t.Fatalf("TrapStats() = (enqueued=%d, sent=%d, dropped=%d), want (%d, %d, 0)",
			enq, sent, dropped, wantTraps, wantTraps)
	}
}

// snmpInbandFixture16781 builds the appliance netns with fxp0 enslaved to
// vrf-mgmt (192.0.2.1) and trust0 in the main table (198.51.100.1, plus an
// optional IPv6 address), with two manager netnses: one reachable only via
// the management VRF and one in-band.
func snmpInbandFixture16781(t *testing.T) (netns.NsHandle, netns.NsHandle, *net.UDPConn, *net.UDPConn, *net.UDPConn) {
	t.Helper()
	// #19088: EnterNewNetns restores the thread before it unlocks it, at
	// cleanup and on a partial create, and keeps it locked if it cannot.
	appliance, err := testguard.EnterNewNetns(t)
	if err != nil {
		t.Skipf("cannot create private appliance netns (needs CAP_NET_ADMIN): %v", err)
	}
	// This fixture starts in a fresh namespace, where lo is down. Bring it up
	// before Bind so Go's generic udp wildcard listener selects its intended
	// dual-stack socket and this cell exercises the IPv6 receive path.
	applianceLoopback, err := netlink.LinkByName("lo")
	if err != nil {
		t.Fatalf("find appliance loopback: %v", err)
	}
	if err := netlink.LinkSetUp(applianceLoopback); err != nil {
		t.Fatalf("bring appliance loopback up: %v", err)
	}

	vrf := &netlink.Vrf{LinkAttrs: netlink.LinkAttrs{Name: config.ManagementVRFDeviceName}, Table: config.ManagementVRFTableID}
	if err := netlink.LinkAdd(vrf); err != nil {
		t.Skipf("cannot create management VRF: %v", err)
	}
	if err := netlink.LinkSetUp(vrf); err != nil {
		t.Fatalf("bring management VRF up: %v", err)
	}
	// Install the production #9819 pref-2000 `l3mdev unreachable` terminator so
	// VRF lookups that miss table 999 fail ENETUNREACH instead of falling
	// through to the main table.
	for _, family := range []int{unix.AF_INET, unix.AF_INET6} {
		installVRFMissTerminator19338(t, family)
	}
	mkVeth := func(name, peer string) {
		attrs := netlink.NewLinkAttrs()
		attrs.Name = name
		if err := netlink.LinkAdd(&netlink.Veth{LinkAttrs: attrs, PeerName: peer}); err != nil {
			t.Skipf("cannot create veth %s/%s: %v", name, peer, err)
		}
	}
	mkVeth("fxp0", "manager0")
	mkVeth("trust0", "inband0")

	byName := func(name string) netlink.Link {
		link, err := netlink.LinkByName(name)
		if err != nil {
			t.Fatalf("find %s: %v", name, err)
		}
		return link
	}
	fxp0 := byName("fxp0")
	trust0 := byName("trust0")
	manager0 := byName("manager0")
	inband0 := byName("inband0")

	managerNS, err := netns.New()
	if err != nil {
		t.Skipf("cannot create manager netns: %v", err)
	}
	if err := netns.Set(appliance); err != nil {
		t.Fatalf("restore appliance netns: %v", err)
	}
	if err := netlink.LinkSetNsFd(manager0, int(managerNS)); err != nil {
		managerNS.Close()
		t.Skipf("move manager veth into its netns: %v", err)
	}
	inbandNS, err := netns.New()
	if err != nil {
		managerNS.Close()
		t.Skipf("cannot create in-band manager netns: %v", err)
	}
	if err := netns.Set(appliance); err != nil {
		t.Fatalf("restore appliance netns: %v", err)
	}
	if err := netlink.LinkSetNsFd(inband0, int(inbandNS)); err != nil {
		inbandNS.Close()
		managerNS.Close()
		t.Skipf("move in-band veth into its netns: %v", err)
	}

	if err := netlink.LinkSetMaster(fxp0, vrf); err != nil {
		t.Fatalf("enslave fxp0 into vrf-mgmt: %v", err)
	}
	addAddr := func(link netlink.Link, cidr string) {
		addr, err := netlink.ParseAddr(cidr)
		if err != nil {
			t.Fatal(err)
		}
		if err := netlink.AddrAdd(link, addr); err != nil {
			t.Fatalf("assign %s: %v", cidr, err)
		}
		if err := netlink.LinkSetUp(link); err != nil {
			t.Fatalf("bring %s up: %v", link.Attrs().Name, err)
		}
	}
	addAddr(fxp0, "192.0.2.1/24")
	addAddr(trust0, "198.51.100.1/24")
	trust6Addr, err := netlink.ParseAddr("2001:db8:178::1/64")
	if err != nil {
		t.Fatal(err)
	}
	trust6Addr.Flags = int(unix.IFA_F_NODAD)
	trust6Available := true
	if err := netlink.AddrAdd(trust0, trust6Addr); err != nil {
		t.Logf("IPv6 in-band cell unavailable: assign trust address: %v", err)
		trust6Available = false
	}
	if trust6Available {
		fxp6Addr, err := netlink.ParseAddr("2001:db8:192::1/64")
		if err != nil {
			t.Fatal(err)
		}
		fxp6Addr.Flags = int(unix.IFA_F_NODAD)
		if err := netlink.AddrAdd(fxp0, fxp6Addr); err != nil {
			t.Fatalf("assign fxp0 IPv6 address: %v", err)
		}
	}

	setupManager := func(ns netns.NsHandle, ifName, cidr, listenIP string) *net.UDPConn {
		if err := netns.Set(ns); err != nil {
			t.Fatalf("enter manager netns: %v", err)
		}
		link := byName(ifName)
		addAddr(link, cidr)
		lo := byName("lo")
		if err := netlink.LinkSetUp(lo); err != nil {
			t.Fatalf("bring manager loopback up: %v", err)
		}
		conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(listenIP)})
		if err != nil {
			t.Fatalf("listen on manager address %s: %v", listenIP, err)
		}
		return conn
	}
	mgmtConn := setupManager(managerNS, "manager0", "192.0.2.2/24", "192.0.2.2")
	inbandConn := setupManager(inbandNS, "inband0", "198.51.100.2/24", "198.51.100.2")
	var inband6Conn *net.UDPConn
	if trust6Available {
		inband6Addr, err := netlink.ParseAddr("2001:db8:178::2/64")
		if err != nil {
			t.Fatal(err)
		}
		inband6Addr.Flags = int(unix.IFA_F_NODAD)
		if err := netlink.AddrAdd(byName("inband0"), inband6Addr); err != nil {
			t.Logf("IPv6 in-band cell unavailable: assign manager address: %v", err)
		} else {
			inband6Conn, err = net.ListenUDP("udp6", &net.UDPAddr{IP: net.ParseIP("2001:db8:178::2")})
			if err != nil {
				t.Logf("IPv6 in-band cell unavailable: listen on manager address: %v", err)
				inband6Conn = nil
			}
		}
	}

	if err := netns.Set(appliance); err != nil {
		mgmtConn.Close()
		inbandConn.Close()
		if inband6Conn != nil {
			inband6Conn.Close()
		}
		t.Fatalf("restore appliance netns after opening manager sockets: %v", err)
	}
	return managerNS, inbandNS, mgmtConn, inbandConn, inband6Conn
}

// TestPktinfoParseOOB16781 pins the pure ancillary-data round trip: a
// received IP_PKTINFO/IPV6_PKTINFO yields ifindex+local-dst, and both reply
// oob arms source the response from the polled address. The main-table
// listener's arm (pinEgress=false) must leave the egress ifindex 0 so the
// kernel routes the reply (#17832) — echoing the received ifindex pins
// userspace-delivered replies onto the xpf-usp0 reinjection TUN. The
// VRF-bound listener's arm (pinEgress=true) must echo the ingress ifindex:
// its sendmsg route lookup needs the explicit oif (#17832 regression
// verification — with ifindex 0 the VRF leg fails ENETUNREACH).
func TestPktinfoParseOOB16781(t *testing.T) {
	v4 := parsePktinfo(pktinfoOOBForTest(t, true))
	if v4.ifindex != 7 || !v4.dst.Equal(net.ParseIP("198.51.100.1")) {
		t.Fatalf("v4 pktinfo = %+v, want ifindex 7 dst 198.51.100.1", v4)
	}
	assertReplyOOB17832(t, v4.oob(false), net.ParseIP("198.51.100.1"), 0)
	assertReplyOOB17832(t, v4.oob(true), net.ParseIP("198.51.100.1"), 7)
	v6 := parsePktinfo(pktinfoOOBForTest(t, false))
	if v6.ifindex != 9 || !v6.dst.Equal(net.ParseIP("2001:db8::1")) {
		t.Fatalf("v6 pktinfo = %+v, want ifindex 9 dst 2001:db8::1", v6)
	}
	assertReplyOOB17832(t, v6.oob(false), net.ParseIP("2001:db8::1"), 0)
	assertReplyOOB17832(t, v6.oob(true), net.ParseIP("2001:db8::1"), 9)
	if got := parsePktinfo(nil); got.ifindex != 0 || got.dst != nil || got.oob(false) != nil {
		t.Fatalf("empty oob pktinfo = %+v, want zero with nil reply oob", got)
	}
}

// TestPktinfoIfindexOnly17800 pins valid ancillary records with a nonzero
// ingress ifindex and an unspecified destination address. The address bytes
// are present in either family’s fixed-size pktinfo record, so parsing keeps
// a non-nil zero address and reply oob still carries the interface. A
// pktinfo value with no destination at all has no family to encode and
// intentionally produces no reply control message.
func TestPktinfoIfindexOnly17800(t *testing.T) {
	for _, tc := range []struct {
		name  string
		oob   []byte
		dst   net.IP
		index int
	}{
		{name: "IPv4", oob: pktinfoOnlyIfindexOOB17800(true, 7), dst: net.ParseIP("0.0.0.0"), index: 7},
		{name: "IPv6", oob: pktinfoOnlyIfindexOOB17800(false, 9), dst: net.ParseIP("::"), index: 9},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := parsePktinfo(tc.oob)
			if got.ifindex != tc.index || got.dst == nil || !got.dst.Equal(tc.dst) {
				t.Fatalf("parsed ifindex-only pktinfo = %+v, want ifindex %d and unspecified %s", got, tc.index, tc.dst)
			}
			assertReplyOOB17832(t, got.oob(true), tc.dst, tc.index)
			assertReplyOOB17832(t, got.oob(false), tc.dst, 0)
		})
	}

	if got := (pktinfo{ifindex: 7}).oob(true); got != nil {
		t.Fatalf("pktinfo without destination produced %d bytes of reply oob; want nil because its family/source is unknown", len(got))
	}
}

func pktinfoOnlyIfindexOOB17800(v4 bool, ifindex int) []byte {
	if v4 {
		return unix.PktInfo4(&unix.Inet4Pktinfo{Ifindex: int32(ifindex)})
	}
	return unix.PktInfo6(&unix.Inet6Pktinfo{Ifindex: uint32(ifindex)})
}

// assertReplyOOB17832 decodes a reply oob produced by pktinfo.oob and
// asserts the pinned source (Spec_dst for v4, Addr for v6) is the polled
// local address and the egress ifindex equals wantIfindex (0 = unpinned
// route lookup, #17832).
func assertReplyOOB17832(t *testing.T, oob []byte, want net.IP, wantIfindex int) {
	t.Helper()
	if oob == nil {
		t.Fatalf("reply oob for %s is nil", want)
	}
	msgs, err := unix.ParseSocketControlMessage(oob)
	if err != nil {
		t.Fatalf("parse reply oob for %s: %v", want, err)
	}
	for i := range msgs {
		m := &msgs[i]
		switch {
		case m.Header.Level == unix.SOL_IP && m.Header.Type == unix.IP_PKTINFO:
			if len(m.Data) < unix.SizeofInet4Pktinfo {
				t.Fatalf("short IP_PKTINFO cmsg (%d bytes) for %s", len(m.Data), want)
			}
			info := (*unix.Inet4Pktinfo)(unsafe.Pointer(&m.Data[0]))
			if info.Ifindex != int32(wantIfindex) {
				t.Fatalf("v4 reply oob egress ifindex = %d for %s; want %d", info.Ifindex, want, wantIfindex)
			}
			if got := net.IP(info.Spec_dst[:]); !got.Equal(want.To4()) {
				t.Fatalf("v4 reply oob source = %s, want %s", got, want)
			}
			return
		case m.Header.Level == unix.SOL_IPV6 && m.Header.Type == unix.IPV6_PKTINFO:
			if len(m.Data) < unix.SizeofInet6Pktinfo {
				t.Fatalf("short IPV6_PKTINFO cmsg (%d bytes) for %s", len(m.Data), want)
			}
			info := (*unix.Inet6Pktinfo)(unsafe.Pointer(&m.Data[0]))
			if info.Ifindex != uint32(wantIfindex) {
				t.Fatalf("v6 reply oob egress ifindex = %d for %s; want %d", info.Ifindex, want, wantIfindex)
			}
			if got := net.IP(info.Addr[:]); !got.Equal(want) {
				t.Fatalf("v6 reply oob source = %s, want %s", got, want)
			}
			return
		}
	}
	t.Fatalf("reply oob for %s carries no pktinfo cmsg", want)
}

func pktinfoOOBForTest(t *testing.T, v4 bool) []byte {
	t.Helper()
	if v4 {
		var info unix.Inet4Pktinfo
		info.Ifindex = 7
		copy(info.Spec_dst[:], net.ParseIP("198.51.100.1").To4())
		copy(info.Addr[:], net.ParseIP("198.51.100.1").To4())
		return unix.PktInfo4(&info)
	}
	var info unix.Inet6Pktinfo
	info.Ifindex = 9
	copy(info.Addr[:], net.ParseIP("2001:db8::1").To16())
	return unix.PktInfo6(&info)
}

// installVRFMissTerminator19338 installs the production #9819 pref-2000
// `l3mdev unreachable` rule in the current netns so VRF lookups that miss
// table 999 fail ENETUNREACH instead of falling through to the main table.
func installVRFMissTerminator19338(t *testing.T, family int) {
	t.Helper()
	req := nl.NewNetlinkRequest(unix.RTM_NEWRULE,
		unix.NLM_F_CREATE|unix.NLM_F_EXCL|unix.NLM_F_ACK)
	msg := nl.NewRtMsg()
	msg.Family = uint8(family)
	msg.Protocol = unix.RTPROT_BOOT
	msg.Scope = unix.RT_SCOPE_UNIVERSE
	msg.Table = unix.RT_TABLE_UNSPEC
	msg.Type = nl.FR_ACT_UNREACHABLE
	req.AddData(msg)
	req.AddData(nl.NewRtAttr(nl.FRA_PRIORITY, nl.Uint32Attr(2000)))
	req.AddData(nl.NewRtAttr(nl.FRA_L3MDEV, nl.Uint8Attr(1)))
	if _, err := req.Execute(unix.NETLINK_ROUTE, 0); err != nil && !errors.Is(err, unix.EEXIST) {
		if family == unix.AF_INET6 && (errors.Is(err, unix.EAFNOSUPPORT) || errors.Is(err, unix.EOPNOTSUPP)) {
			t.Logf("IPv6 l3mdev unreachable rule unavailable: %v", err)
			return
		}
		t.Fatalf("install pref-2000 l3mdev unreachable (family %d): %v", family, err)
	}
}
