package daemon

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

// #12583 real-kernel cells. They SKIP without a private netns (run under
// `unshare -rn`). fxp* links are enslaved to a VRF on table 999, so their
// connected routes are the kernel's own; ge-0-0-0 stays in the main table.
// Every apply runs the production applyMgmtVRFRoutesTo through
// countingMgmtProgrammer12539 and checks its error, its replace and delete
// counts, and the link the kernel lists the backup-router on.

type backupKernelEnv12583 struct {
	t       *testing.T
	vrf     netlink.Link
	nlh     *netlink.Handle
	counter *countingMgmtProgrammer12539
	links   map[string]netlink.Link
	names   map[int]string
}

func newBackupKernelEnv12583(t *testing.T) *backupKernelEnv12583 {
	t.Helper()
	enterPrivateNetns9813(t)
	if err := netlink.LinkAdd(&netlink.Vrf{
		LinkAttrs: netlink.LinkAttrs{Name: mgmtVRFDeviceName},
		Table:     uint32(mgmtVRFTableID),
	}); err != nil {
		if os.Getenv("XPF_REQUIRE_NETNS") != "" {
			t.Fatalf("cannot create a table-%d VRF in this netns (is the vrf module loaded?): %v (XPF_REQUIRE_NETNS is set)", mgmtVRFTableID, err)
		}
		t.Skipf("cannot create a table-%d VRF in this netns (is the vrf module loaded?): %v", mgmtVRFTableID, err)
	}
	vrf, err := netlink.LinkByName(mgmtVRFDeviceName)
	if err != nil {
		t.Fatalf("lookup %s: %v", mgmtVRFDeviceName, err)
	}
	if err := netlink.LinkSetUp(vrf); err != nil {
		t.Fatalf("bring %s up: %v", mgmtVRFDeviceName, err)
	}
	nlh, err := netlink.NewHandle()
	if err != nil {
		t.Fatalf("netlink.NewHandle: %v", err)
	}
	t.Cleanup(nlh.Close)
	return &backupKernelEnv12583{
		t:       t,
		vrf:     vrf,
		nlh:     nlh,
		counter: &countingMgmtProgrammer12539{Handle: nlh},
		links:   make(map[string]netlink.Link),
		names:   make(map[int]string),
	}
}

// link creates an up dummy link; a management link is enslaved to the VRF.
func (e *backupKernelEnv12583) link(name string, management bool) {
	e.t.Helper()
	if err := netlink.LinkAdd(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: name}}); err != nil {
		e.t.Fatalf("add %s: %v", name, err)
	}
	link, err := netlink.LinkByName(name)
	if err != nil {
		e.t.Fatalf("lookup %s: %v", name, err)
	}
	if management {
		if err := netlink.LinkSetMasterByIndex(link, e.vrf.Attrs().Index); err != nil {
			e.t.Fatalf("enslave %s to %s: %v", name, mgmtVRFDeviceName, err)
		}
	}
	if err := netlink.LinkSetUp(link); err != nil {
		e.t.Fatalf("bring %s up: %v", name, err)
	}
	e.links[name] = link
	e.names[link.Attrs().Index] = name
}

// veth creates an up veth pair (name <-> peerName); when management is true,
// name is enslaved to vrf-mgmt so its connected routes land in table 999.
func (e *backupKernelEnv12583) veth(name, peerName string, management bool) {
	e.t.Helper()
	if err := netlink.LinkAdd(&netlink.Veth{
		LinkAttrs: netlink.LinkAttrs{Name: name},
		PeerName:  peerName,
	}); err != nil {
		e.t.Fatalf("add veth %s/%s: %v", name, peerName, err)
	}
	link, err := netlink.LinkByName(name)
	if err != nil {
		e.t.Fatalf("lookup %s: %v", name, err)
	}
	peer, err := netlink.LinkByName(peerName)
	if err != nil {
		e.t.Fatalf("lookup %s: %v", peerName, err)
	}
	if management {
		if err := netlink.LinkSetMasterByIndex(link, e.vrf.Attrs().Index); err != nil {
			e.t.Fatalf("enslave %s to %s: %v", name, mgmtVRFDeviceName, err)
		}
	}
	if err := netlink.LinkSetUp(peer); err != nil {
		e.t.Fatalf("bring %s up: %v", peerName, err)
	}
	if err := netlink.LinkSetUp(link); err != nil {
		e.t.Fatalf("bring %s up: %v", name, err)
	}
	e.links[name] = link
	e.names[link.Attrs().Index] = name
	e.links[peerName] = peer
	e.names[peer.Attrs().Index] = peerName
}

// installVRFMissTerminator installs the #9819 pref-2000 `l3mdev unreachable`
// rule so a VRF lookup that misses table 999 fails closed instead of falling
// through to the main table.
func (e *backupKernelEnv12583) installVRFMissTerminator(family int) {
	e.t.Helper()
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
		e.t.Fatalf("install pref-2000 l3mdev unreachable (family %d): %v", family, err)
	}
}

func (e *backupKernelEnv12583) neigh(name, ipStr, macStr string) {
	e.t.Helper()
	mac, err := net.ParseMAC(macStr)
	if err != nil {
		e.t.Fatalf("ParseMAC(%q): %v", macStr, err)
	}
	ip := net.ParseIP(ipStr)
	family := netlink.FAMILY_V4
	if ip.To4() == nil {
		family = netlink.FAMILY_V6
	}
	if err := netlink.NeighSet(&netlink.Neigh{
		LinkIndex:    e.links[name].Attrs().Index,
		Family:       family,
		State:        netlink.NUD_PERMANENT,
		IP:           ip,
		HardwareAddr: mac,
	}); err != nil {
		e.t.Fatalf("NeighSet %s on %s: %v", ipStr, name, err)
	}
}

func (e *backupKernelEnv12583) assertNoNonMgmtTable999Route(family int, nonMgmtName string) {
	e.t.Helper()
	nonMgmtIdx := e.links[nonMgmtName].Attrs().Index
	routes, err := e.nlh.RouteListFiltered(family, &netlink.Route{Table: mgmtVRFTableID}, netlink.RT_FILTER_TABLE)
	if err != nil {
		e.t.Fatalf("list table %d (family %d): %v", mgmtVRFTableID, family, err)
	}
	for _, r := range routes {
		if r.LinkIndex == nonMgmtIdx {
			e.t.Fatalf("table %d contains route egressing non-management link %s: %+v", mgmtVRFTableID, nonMgmtName, r)
		}
		for _, hop := range r.MultiPath {
			if hop != nil && hop.LinkIndex == nonMgmtIdx {
				e.t.Fatalf("table %d contains multipath leg egressing non-management link %s: %+v", mgmtVRFTableID, nonMgmtName, r)
			}
		}
	}
}

func htons19438(v uint16) uint16 {
	var b [2]byte
	binary.BigEndian.PutUint16(b[:], v)
	return binary.NativeEndian.Uint16(b[:])
}

func (e *backupKernelEnv12583) openPacketCapture(peerName string) int {
	e.t.Helper()
	proto := htons19438(unix.ETH_P_ALL)
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, int(proto))
	if err != nil {
		e.t.Fatalf("AF_PACKET socket on %s: %v", peerName, err)
	}
	e.t.Cleanup(func() { _ = unix.Close(fd) })
	if err := unix.Bind(fd, &unix.SockaddrLinklayer{
		Protocol: proto,
		Ifindex:  e.links[peerName].Attrs().Index,
	}); err != nil {
		e.t.Fatalf("AF_PACKET bind %s: %v", peerName, err)
	}
	return fd
}

func drainPacketCapture19438(fd int) {
	tv := unix.Timeval{Usec: 1000}
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)
	buf := make([]byte, 2048)
	for {
		if _, _, err := unix.Recvfrom(fd, buf, unix.MSG_DONTWAIT); err != nil {
			return
		}
	}
}

func countCapturedMarker19438(t *testing.T, fd int, marker []byte, timeoutUsec int64) int {
	t.Helper()
	deadline := time.Now().Add(time.Duration(timeoutUsec) * time.Microsecond)
	buf := make([]byte, 2048)
	hits := 0
	for {
		rem := time.Until(deadline)
		if rem <= 0 {
			return hits
		}
		tv := unix.NsecToTimeval(rem.Nanoseconds())
		if tv.Sec == 0 && tv.Usec == 0 {
			tv.Usec = 1
		}
		if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv); err != nil {
			t.Fatalf("set AF_PACKET SO_RCVTIMEO: %v", err)
		}
		n, _, err := unix.Recvfrom(fd, buf, 0)
		if err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EWOULDBLOCK) {
				return hits
			}
			t.Fatalf("AF_PACKET recvfrom: %v", err)
		}
		if bytes.Contains(buf[:n], marker) {
			hits++
		}
	}
}

func sendMgmtVRFUDP19438(t *testing.T, family int, dstIP string, dstPort int, payload []byte) error {
	t.Helper()
	domain := unix.AF_INET
	if family == netlink.FAMILY_V6 {
		domain = unix.AF_INET6
	}
	fd, err := unix.Socket(domain, unix.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatalf("UDP socket (family %d): %v", family, err)
	}
	defer unix.Close(fd)
	if err := unix.SetsockoptString(fd, unix.SOL_SOCKET, unix.SO_BINDTODEVICE, mgmtVRFDeviceName); err != nil {
		t.Fatalf("SO_BINDTODEVICE(%s): %v", mgmtVRFDeviceName, err)
	}
	ip := net.ParseIP(dstIP)
	var sa unix.Sockaddr
	if family == netlink.FAMILY_V6 {
		var addr [16]byte
		copy(addr[:], ip.To16())
		sa = &unix.SockaddrInet6{Port: dstPort, Addr: addr}
	} else {
		var addr [4]byte
		copy(addr[:], ip.To4())
		sa = &unix.SockaddrInet4{Port: dstPort, Addr: addr}
	}
	return unix.Sendto(fd, payload, 0, sa)
}

func (e *backupKernelEnv12583) addr(name, cidr string, add bool) {
	e.t.Helper()
	addr, err := netlink.ParseAddr(cidr)
	if err != nil {
		e.t.Fatalf("ParseAddr(%q): %v", cidr, err)
	}
	addr.Flags = unix.IFA_F_NODAD
	if add {
		err = netlink.AddrAdd(e.links[name], addr)
	} else {
		err = netlink.AddrDel(e.links[name], addr)
	}
	if err != nil {
		e.t.Fatalf("address %s on %s (add=%v): %v", cidr, name, add, err)
	}
}

// backupLink names the link the kernel lists the metric-250 route via gateway
// on in table 999, or returns "" when it is absent.
func (e *backupKernelEnv12583) backupLink(gateway string) string {
	e.t.Helper()
	gw := net.ParseIP(gateway)
	family := netlink.FAMILY_V4
	if gw.To4() == nil {
		family = netlink.FAMILY_V6
	}
	routes, err := e.nlh.RouteListFiltered(family, &netlink.Route{Table: mgmtVRFTableID}, netlink.RT_FILTER_TABLE)
	if err != nil {
		e.t.Fatalf("list table %d: %v", mgmtVRFTableID, err)
	}
	for _, route := range routes {
		if route.Priority == 250 && route.Gw.Equal(gw) {
			if name, ok := e.names[route.LinkIndex]; ok {
				return name
			}
			return fmt.Sprintf("ifindex %d", route.LinkIndex)
		}
	}
	return ""
}

type backupApply12583 struct {
	step     string
	err      bool
	errIs    error
	replaced int
	deleted  int
	link     string // where the kernel lists the backup-router; "" = absent
}

func (e *backupKernelEnv12583) apply(d *Daemon, mgmtSet map[string]bool, gateway string, want backupApply12583) {
	e.t.Helper()
	e.counter.replaced, e.counter.deleted = 0, 0
	err := d.applyMgmtVRFRoutesTo(e.counter, nil, mgmtSet)
	link := e.backupLink(gateway)
	if (err != nil) != want.err || (want.errIs != nil && !errors.Is(err, want.errIs)) ||
		e.counter.replaced != want.replaced ||
		e.counter.deleted != want.deleted || link != want.link {
		e.t.Fatalf("%s: err=%v replaced=%d deleted=%d backup-router link=%q; want error=%v (is %v) replaced=%d deleted=%d link=%q",
			want.step, err, e.counter.replaced, e.counter.deleted, link,
			want.err, want.errIs, want.replaced, want.deleted, want.link)
	}
}

// P0: an unchanged backup-router in either family is installed on fxp0 once,
// then repeated reconciles neither replace nor delete it. Each family gets a
// fresh netns; the families are not subtests so that a missing netns skips
// the cell itself instead of reporting a pass over two skipped subtests.
func TestBackupRouterSteadyStateOnKernel12583(t *testing.T) {
	for _, gateway := range []string{"192.0.2.1", "2001:db8:10::1"} {
		e := newBackupKernelEnv12583(t)
		e.link("fxp0", true)
		e.addr("fxp0", "192.0.2.2/24", true)
		e.addr("fxp0", "2001:db8:10::2/64", true)
		d := &Daemon{store: testStoreWithSetConfig(t, []string{
			"set interfaces fxp0 unit 0 family inet address 192.0.2.2/24",
			"set interfaces fxp0 unit 0 family inet6 address 2001:db8:10::2/64",
			"set system backup-router " + gateway,
		})}
		mgmtSet := map[string]bool{"fxp0": true}
		for pass, want := range []backupApply12583{
			{replaced: 1, link: "fxp0"},
			{link: "fxp0"},
			{link: "fxp0"},
		} {
			want.step = fmt.Sprintf("%s apply %d", gateway, pass+1)
			e.apply(d, mgmtSet, gateway, want)
		}
	}
}

// P1: the gateway's subnet moves from fxp0 to fxp1. fxp0 keeps another
// address, so the kernel keeps listing the route on fxp0 until the reconcile
// moves it to fxp1 in place.
func TestBackupRouterFollowsGatewayMoveOnKernel12583(t *testing.T) {
	const gateway = "192.0.2.1"
	e := newBackupKernelEnv12583(t)
	e.link("fxp0", true)
	e.link("fxp1", true)
	e.addr("fxp0", "192.0.2.2/24", true)
	e.addr("fxp0", "10.9.9.2/24", true)
	d := &Daemon{store: testStoreWithSetConfig(t, []string{"set system backup-router " + gateway})}
	mgmtSet := map[string]bool{"fxp0": true, "fxp1": true}
	e.apply(d, mgmtSet, gateway, backupApply12583{step: "apply 1", replaced: 1, link: "fxp0"})
	e.addr("fxp1", "192.0.2.3/24", true)
	e.addr("fxp0", "192.0.2.2/24", false)
	if link := e.backupLink(gateway); link != "fxp0" {
		t.Fatalf("precondition: after the subnet moved the kernel lists the backup-router on %q, want fxp0", link)
	}
	e.apply(d, mgmtSet, gateway, backupApply12583{step: "apply 2 (subnet on fxp1)", replaced: 1, link: "fxp1"})
	e.apply(d, mgmtSet, gateway, backupApply12583{step: "apply 3", link: "fxp1"})
}

// P2: the gateway's subnet is removed from fxp0, which keeps another address,
// so the kernel keeps listing the unreachable route. Because no management
// interface carries the gateway, the reconcile refuses installation without
// sending an unpinned replace, returns ENETUNREACH, and deletes the stale
// route; the next apply fails closed again (#5867, #19438).
func TestBackupRouterUnreachableGatewayFailsClosedOnKernel12583(t *testing.T) {
	const gateway = "192.0.2.1"
	e := newBackupKernelEnv12583(t)
	e.link("fxp0", true)
	e.addr("fxp0", "192.0.2.2/24", true)
	e.addr("fxp0", "10.9.9.2/24", true)
	d := &Daemon{store: testStoreWithSetConfig(t, []string{"set system backup-router " + gateway})}
	mgmtSet := map[string]bool{"fxp0": true}
	e.apply(d, mgmtSet, gateway, backupApply12583{step: "apply 1", replaced: 1, link: "fxp0"})
	e.addr("fxp0", "192.0.2.2/24", false)
	if link := e.backupLink(gateway); link != "fxp0" {
		t.Fatalf("precondition: after the subnet was removed the kernel lists the backup-router on %q, want fxp0", link)
	}
	e.apply(d, mgmtSet, gateway, backupApply12583{
		step: "apply 2 (gateway unreachable)", err: true, errIs: unix.ENETUNREACH, replaced: 0, deleted: 1,
	})
	e.apply(d, mgmtSet, gateway, backupApply12583{
		step: "apply 3", err: true, errIs: unix.ENETUNREACH, replaced: 0,
	})
}

// P3 (#19438): before fxp0 carries the IPv4 backup-router gateway subnet while
// non-management ge-0-0-0 carries it in the main table, table 999 must NEVER
// install a route egressing ge-0-0-0: apply fails closed with ENETUNREACH
// (latching management-route debt for retry), reaps any pre-existing stale
// table-999 route on ge-0-0-0, and zero vrf-mgmt-bound UDP datagrams egress
// ge-0-0-0. Once fxp0 acquires the gateway subnet, the backup-router installs
// cleanly onto fxp0 and vrf-mgmt UDP datagrams egress fxp0 (never ge-0-0-0).
func TestBackupRouterLeavesNonManagementLinkOnKernel12583(t *testing.T) {
	const (
		gateway   = "192.0.2.1"
		remoteDst = "198.51.100.1"
	)
	marker := []byte("XPF-19438-MGMT-PROBE-V4")
	e := newBackupKernelEnv12583(t)
	e.installVRFMissTerminator(unix.AF_INET)
	e.veth("fxp0", "fxp0-peer", true)
	e.veth("ge-0-0-0", "ge-0-0-0-peer", false)
	e.addr("ge-0-0-0", "192.0.2.10/24", true)
	e.neigh("ge-0-0-0", gateway, "02:00:00:00:00:aa")
	if err := e.nlh.RouteReplace(&netlink.Route{
		Family:    netlink.FAMILY_V4,
		Dst:       mustRoute11449(t, "0.0.0.0/0"),
		Gw:        net.ParseIP(gateway),
		LinkIndex: e.links["ge-0-0-0"].Attrs().Index,
		Table:     unix.RT_TABLE_MAIN,
	}); err != nil {
		t.Fatalf("seed main default route on ge-0-0-0: %v", err)
	}
	geTap := e.openPacketCapture("ge-0-0-0-peer")
	fxpTap := e.openPacketCapture("fxp0-peer")

	d := &Daemon{store: testStoreWithSetConfig(t, []string{"set system backup-router " + gateway})}
	mgmtSet := map[string]bool{"fxp0": true}
	e.apply(d, mgmtSet, gateway, backupApply12583{
		step: "apply 1 (fxp0 unaddressed; must refuse ge-0-0-0)", err: true, errIs: unix.ENETUNREACH, replaced: 0, link: "",
	})
	e.assertNoNonMgmtTable999Route(netlink.FAMILY_V4, "ge-0-0-0")
	e.apply(d, mgmtSet, gateway, backupApply12583{
		step: "apply 2 (still unaddressed; still refused)", err: true, errIs: unix.ENETUNREACH, replaced: 0, link: "",
	})
	e.assertNoNonMgmtTable999Route(netlink.FAMILY_V4, "ge-0-0-0")

	// Real packet-path proof: a vrf-mgmt-bound UDP socket must fail with
	// ENETUNREACH and emit zero datagrams onto ge-0-0-0's peer.
	drainPacketCapture19438(geTap)
	if err := sendMgmtVRFUDP19438(t, netlink.FAMILY_V4, remoteDst, 9999, marker); !errors.Is(err, unix.ENETUNREACH) {
		t.Fatalf("vrf-mgmt UDP send without fxp0 route: err=%v, want ENETUNREACH", err)
	}
	if leaked := countCapturedMarker19438(t, geTap, marker, 50_000); leaked != 0 {
		t.Fatalf("captured %d vrf-mgmt IPv4 UDP datagrams on ge-0-0-0-peer, want 0", leaked)
	}

	// Stale pre-existing xpf-owned route on ge-0-0-0 (e.g. from a prior build)
	// must be reaped while still refusing installation.
	if err := e.nlh.RouteReplace(&netlink.Route{
		Family:    netlink.FAMILY_V4,
		Dst:       mustRoute11449(t, "0.0.0.0/0"),
		Gw:        net.ParseIP(gateway),
		LinkIndex: e.links["ge-0-0-0"].Attrs().Index,
		Table:     mgmtVRFTableID,
		Type:      unix.RTN_UNICAST,
		Protocol:  config.ManagementVRFMultipathStaticProtocol,
		Realm:     mgmtStaticRouteRealm,
		Priority:  250,
	}); err != nil {
		t.Fatalf("seed stale ge-0-0-0 backup-router route: %v", err)
	}
	if link := e.backupLink(gateway); link != "ge-0-0-0" {
		t.Fatalf("precondition: seeded stale IPv4 backup-router listed on %q, want ge-0-0-0", link)
	}
	e.apply(d, mgmtSet, gateway, backupApply12583{
		step: "apply stale reap (deletes ge-0-0-0 route)", err: true, errIs: unix.ENETUNREACH, replaced: 0, deleted: 1, link: "",
	})
	e.assertNoNonMgmtTable999Route(netlink.FAMILY_V4, "ge-0-0-0")

	// Once fxp0 carries the gateway subnet, the backup-router installs cleanly
	// onto fxp0 and management UDP traffic egresses fxp0 (still zero on ge-0-0-0).
	e.addr("fxp0", "192.0.2.2/24", true)
	e.neigh("fxp0", gateway, "02:00:00:00:00:bb")
	e.apply(d, mgmtSet, gateway, backupApply12583{step: "apply 3 (fxp0 connected)", replaced: 1, link: "fxp0"})
	e.apply(d, mgmtSet, gateway, backupApply12583{step: "apply 4 (steady-state)", link: "fxp0"})
	e.assertNoNonMgmtTable999Route(netlink.FAMILY_V4, "ge-0-0-0")

	drainPacketCapture19438(geTap)
	drainPacketCapture19438(fxpTap)
	if err := sendMgmtVRFUDP19438(t, netlink.FAMILY_V4, remoteDst, 9999, marker); err != nil {
		t.Fatalf("vrf-mgmt UDP send after fxp0 connected: %v", err)
	}
	if delivered := countCapturedMarker19438(t, fxpTap, marker, 200_000); delivered < 1 {
		t.Fatalf("captured %d vrf-mgmt IPv4 UDP datagrams on fxp0-peer after install, want >= 1", delivered)
	}
	if leaked := countCapturedMarker19438(t, geTap, marker, 50_000); leaked != 0 {
		t.Fatalf("captured %d vrf-mgmt IPv4 UDP datagrams on ge-0-0-0-peer after fxp0 install, want 0", leaked)
	}
}

// #19438 IPv6 non-inferred twin: fxp0 has NO configured IPv6 prefix (so
// inferIPv6StaticNextHopInterfaces does not infer fxp0), while ge-0-0-0 carries
// the gateway subnet in the main table. Table 999 must never install the
// backup-router via ge-0-0-0, must fail closed with ENETUNREACH and reap any
// stale ge-0-0-0 route, and zero vrf-mgmt-bound UDPv6 datagrams may egress
// ge-0-0-0. Once fxp0 acquires the subnet at runtime (live SCOPE_UNIVERSE
// connected route in table 999), the backup-router installs cleanly onto fxp0.
func TestBackupRouterIPv6LeavesNonManagementLinkOnKernel19438(t *testing.T) {
	const (
		gateway   = "2001:db8:10::1"
		remoteDst = "2001:db8:200::1"
	)
	marker := []byte("XPF-19438-MGMT-PROBE-V6")
	e := newBackupKernelEnv12583(t)
	e.installVRFMissTerminator(unix.AF_INET6)
	e.veth("fxp0", "fxp0-peer", true)
	e.veth("ge-0-0-0", "ge-0-0-0-peer", false)
	e.addr("ge-0-0-0", "2001:db8:10::10/64", true)
	e.neigh("ge-0-0-0", gateway, "02:00:00:00:00:aa")
	if err := e.nlh.RouteReplace(&netlink.Route{
		Family:    netlink.FAMILY_V6,
		Dst:       mustRoute11449(t, "::/0"),
		Gw:        net.ParseIP(gateway),
		LinkIndex: e.links["ge-0-0-0"].Attrs().Index,
		Table:     unix.RT_TABLE_MAIN,
	}); err != nil {
		t.Fatalf("seed main IPv6 default route on ge-0-0-0: %v", err)
	}
	geTap := e.openPacketCapture("ge-0-0-0-peer")
	fxpTap := e.openPacketCapture("fxp0-peer")

	// Deliberately NO configured IPv6 address on fxp0 (non-inferred).
	d := &Daemon{store: testStoreWithSetConfig(t, []string{"set system backup-router " + gateway})}
	mgmtSet := map[string]bool{"fxp0": true}
	e.apply(d, mgmtSet, gateway, backupApply12583{
		step: "apply 1 (fxp0 unaddressed; must refuse ge-0-0-0)", err: true, errIs: unix.ENETUNREACH, replaced: 0, link: "",
	})
	e.assertNoNonMgmtTable999Route(netlink.FAMILY_V6, "ge-0-0-0")
	e.apply(d, mgmtSet, gateway, backupApply12583{
		step: "apply 2 (still unaddressed; still refused)", err: true, errIs: unix.ENETUNREACH, replaced: 0, link: "",
	})
	e.assertNoNonMgmtTable999Route(netlink.FAMILY_V6, "ge-0-0-0")

	// Real packet-path proof (unaddressed fxp0): a vrf-mgmt-bound UDPv6 socket
	// must fail closed (ENETUNREACH or EADDRNOTAVAIL when fxp0 has no global
	// IPv6 address) and emit zero datagrams onto ge-0-0-0's peer.
	drainPacketCapture19438(geTap)
	if err := sendMgmtVRFUDP19438(t, netlink.FAMILY_V6, remoteDst, 9999, marker); !errors.Is(err, unix.ENETUNREACH) && !errors.Is(err, unix.EADDRNOTAVAIL) {
		t.Fatalf("vrf-mgmt UDPv6 send without fxp0 route: err=%v, want ENETUNREACH or EADDRNOTAVAIL", err)
	}
	if leaked := countCapturedMarker19438(t, geTap, marker, 50_000); leaked != 0 {
		t.Fatalf("captured %d vrf-mgmt IPv6 UDP datagrams on ge-0-0-0-peer, want 0", leaked)
	}

	// Even when fxp0 carries an unrelated global IPv6 address (so vrf-mgmt has
	// a valid global source address), the backup-router must still be refused
	// and the vrf-mgmt UDPv6 send must terminate with ENETUNREACH (zero leak).
	e.addr("fxp0", "2001:db8:99::2/64", true)
	e.apply(d, mgmtSet, gateway, backupApply12583{
		step: "apply with unrelated fxp0 subnet (still refused)", err: true, errIs: unix.ENETUNREACH, replaced: 0, link: "",
	})
	e.assertNoNonMgmtTable999Route(netlink.FAMILY_V6, "ge-0-0-0")
	drainPacketCapture19438(geTap)
	if err := sendMgmtVRFUDP19438(t, netlink.FAMILY_V6, remoteDst, 9999, marker); !errors.Is(err, unix.ENETUNREACH) {
		t.Fatalf("vrf-mgmt UDPv6 send with unrelated fxp0 subnet: err=%v, want ENETUNREACH", err)
	}
	if leaked := countCapturedMarker19438(t, geTap, marker, 50_000); leaked != 0 {
		t.Fatalf("captured %d vrf-mgmt IPv6 UDP datagrams on ge-0-0-0-peer with unrelated fxp0 subnet, want 0", leaked)
	}

	// Seed a stale pre-existing xpf-owned IPv6 backup-router on ge-0-0-0 and
	// verify reconcile reaps it while failing closed.
	if err := e.nlh.RouteReplace(&netlink.Route{
		Family:    netlink.FAMILY_V6,
		Dst:       mustRoute11449(t, "::/0"),
		Gw:        net.ParseIP(gateway),
		LinkIndex: e.links["ge-0-0-0"].Attrs().Index,
		Table:     mgmtVRFTableID,
		Type:      unix.RTN_UNICAST,
		Protocol:  config.ManagementVRFMultipathStaticProtocol,
		Priority:  250,
	}); err != nil {
		t.Fatalf("seed stale ge-0-0-0 IPv6 backup-router route: %v", err)
	}
	if link := e.backupLink(gateway); link != "ge-0-0-0" {
		t.Fatalf("precondition: seeded stale IPv6 backup-router listed on %q, want ge-0-0-0", link)
	}
	e.apply(d, mgmtSet, gateway, backupApply12583{
		step: "apply stale reap (deletes ge-0-0-0 v6 route)", err: true, errIs: unix.ENETUNREACH, replaced: 0, deleted: 1, link: "",
	})
	e.assertNoNonMgmtTable999Route(netlink.FAMILY_V6, "ge-0-0-0")

	// Once fxp0 acquires 2001:db8:10::2/64 at runtime (live SCOPE_UNIVERSE
	// connected route in table 999, still unconfigured in cfg), reconcile
	// resolves fxp0's LinkIndex and installs the IPv6 backup-router on fxp0.
	e.addr("fxp0", "2001:db8:10::2/64", true)
	e.neigh("fxp0", gateway, "02:00:00:00:00:bb")
	e.apply(d, mgmtSet, gateway, backupApply12583{step: "apply 3 (fxp0 connected)", replaced: 1, link: "fxp0"})
	e.apply(d, mgmtSet, gateway, backupApply12583{step: "apply 4 (steady-state)", link: "fxp0"})
	e.assertNoNonMgmtTable999Route(netlink.FAMILY_V6, "ge-0-0-0")

	drainPacketCapture19438(geTap)
	drainPacketCapture19438(fxpTap)
	if err := sendMgmtVRFUDP19438(t, netlink.FAMILY_V6, remoteDst, 9999, marker); err != nil {
		t.Fatalf("vrf-mgmt UDPv6 send after fxp0 connected: %v", err)
	}
	if delivered := countCapturedMarker19438(t, fxpTap, marker, 200_000); delivered < 1 {
		t.Fatalf("captured %d vrf-mgmt IPv6 UDP datagrams on fxp0-peer after install, want >= 1", delivered)
	}
	if leaked := countCapturedMarker19438(t, geTap, marker, 50_000); leaked != 0 {
		t.Fatalf("captured %d vrf-mgmt IPv6 UDP datagrams on ge-0-0-0-peer after fxp0 install, want 0", leaked)
	}
}

// #14972: removing the backup-router from the config reaps its kernel route
// in both families. The IPv6 leg is the regression cell: the kernel stored
// no RTA_FLOW for it, so before the protocol marker it read back unowned and
// survived every reconcile.
func TestBackupRouterRemovedOnKernel14972(t *testing.T) {
	for _, gateway := range []string{"192.0.2.1", "2001:db8:10::1"} {
		e := newBackupKernelEnv12583(t)
		e.link("fxp0", true)
		e.addr("fxp0", "192.0.2.2/24", true)
		e.addr("fxp0", "2001:db8:10::2/64", true)
		d := &Daemon{store: testStoreWithSetConfig(t, []string{
			"set interfaces fxp0 unit 0 family inet address 192.0.2.2/24",
			"set interfaces fxp0 unit 0 family inet6 address 2001:db8:10::2/64",
			"set system backup-router " + gateway,
		})}
		mgmtSet := map[string]bool{"fxp0": true}
		e.apply(d, mgmtSet, gateway, backupApply12583{step: gateway + " install", replaced: 1, link: "fxp0"})
		d.store = testStoreWithSetConfig(t, []string{})
		e.apply(d, mgmtSet, gateway, backupApply12583{step: gateway + " removed", deleted: 1, link: ""})
		e.apply(d, mgmtSet, gateway, backupApply12583{step: gateway + " removed steady-state", link: ""})
	}
}
