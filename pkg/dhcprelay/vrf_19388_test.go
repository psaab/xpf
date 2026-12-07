//go:build linux

package dhcprelay

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv4"
	"github.com/insomniacslk/dhcp/dhcpv6"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"

	"github.com/psaab/xpf/internal/testguard"
	"github.com/psaab/xpf/pkg/config"
)

const netnsChildEnv19388 = "XPF_DHCPRELAY_NETNS_19388"

// TestDHCPv4VRFScopedServerBind19388 verifies that DHCPv4 relay binds its
// server-facing giaddr:67 socket with SO_BINDTODEVICE=<vrfDevice> for
// VRF-enslaved interfaces and "" for default-VRF interfaces, reports VRFDevice
// in Stats(), and restarts only the affected relay when its VRF scope changes
// across Apply calls (#19388).
func TestDHCPv4VRFScopedServerBind19388(t *testing.T) {
	type bindCall struct {
		ifaceName string
		broadcast bool
		addr      string
	}
	var (
		mu    sync.Mutex
		calls []bindCall
		ready = make(chan bindCall, 16)
	)
	m := testManager(func(_ context.Context, ifaceName string, _ bool, broadcast bool, bindAddr *net.UDPAddr) (net.PacketConn, error) {
		c := bindCall{ifaceName: ifaceName, broadcast: broadcast, addr: bindAddr.String()}
		mu.Lock()
		calls = append(calls, c)
		mu.Unlock()
		ready <- c
		return newFakeConn(), nil
	})
	m.SetIfNameResolver(func(ref string) string {
		switch ref {
		case "ge-0/0/0.0":
			return "ge-0-0-0"
		case "ge-0/0/1.0":
			return "ge-0-0-1"
		default:
			return ref
		}
	})
	vrfMap := map[string]string{
		"ge-0/0/0.0": "vrf-red",
		"ge-0/0/1.0": "",
	}
	var vrfMu sync.Mutex
	m.SetVRFDeviceResolver(func(ref string) string {
		vrfMu.Lock()
		defer vrfMu.Unlock()
		return vrfMap[ref]
	})

	cfg := &config.DHCPRelayConfig{
		ServerGroups: map[string]*config.DHCPRelayServerGroup{
			"sg": {Name: "sg", Servers: []string{"192.0.2.1"}},
		},
		Groups: map[string]*config.DHCPRelayGroup{
			"g": {
				Name:              "g",
				ActiveServerGroup: "sg",
				Interfaces:        []string{"ge-0/0/0.0", "ge-0/0/1.0"},
			},
		},
	}
	if err := m.Apply(context.Background(), cfg); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	defer m.Stop()

	// Wait for 4 binds (2 interfaces * client+server).
	for i := 0; i < 4; i++ {
		select {
		case <-ready:
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for bind #%d", i+1)
		}
	}

	mu.Lock()
	var sawRedServer, sawDefaultServer bool
	snap := append([]bindCall(nil), calls...)
	mu.Unlock()
	for _, c := range snap {
		if !c.broadcast && c.addr == "10.0.0.254:67" {
			if c.ifaceName == "vrf-red" {
				sawRedServer = true
			}
			if c.ifaceName == "" {
				sawDefaultServer = true
			}
		}
	}
	if !sawRedServer {
		t.Fatalf("expected VRF-scoped server bind with ifaceName=vrf-red; calls=%+v", snap)
	}
	if !sawDefaultServer {
		t.Fatalf("expected unscoped default-VRF server bind with ifaceName=\"\"; calls=%+v", snap)
	}

	gotVRF := map[string]string{}
	for _, st := range m.Stats() {
		gotVRF[st.Interface] = st.VRFDevice
	}
	if gotVRF["ge-0/0/0.0"] != "vrf-red" || gotVRF["ge-0/0/1.0"] != "" {
		t.Fatalf("Stats VRFDevice map = %v, want ge-0/0/0.0=vrf-red, ge-0/0/1.0=\"\"", gotVRF)
	}

	// Move ge-0/0/0.0 from vrf-red to vrf-blue; Apply must restart only
	// ge-0/0/0.0 (2 more binds: client + vrf-blue server) and leave ge-0/0/1.0 untouched.
	vrfMu.Lock()
	vrfMap["ge-0/0/0.0"] = "vrf-blue"
	vrfMu.Unlock()
	if err := m.Apply(context.Background(), cfg); err != nil {
		t.Fatalf("second Apply: %v", err)
	}
	var sawBlueServer bool
	for i := 0; i < 2; i++ {
		select {
		case c := <-ready:
			if !c.broadcast && c.ifaceName == "vrf-blue" {
				sawBlueServer = true
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for VRF-blue rebind #%d", i+1)
		}
	}
	if !sawBlueServer {
		mu.Lock()
		snap2 := append([]bindCall(nil), calls...)
		mu.Unlock()
		t.Fatalf("expected rebind to vrf-blue after VRF scope change; calls=%+v", snap2)
	}
	mu.Lock()
	total := len(calls)
	mu.Unlock()
	if total != 6 {
		t.Fatalf("total binds = %d, want 6 (default-VRF ge-0/0/1.0 must not churn)", total)
	}
}

// TestDHCPv4VRFMasterMoveSeqAndVRFIfindexDrift19388 pins both VRF lifecycle
// restart triggers for DHCPv4:
//  1. Apply restarts ONLY an interface whose VRFMasterMoveSeq advanced.
//  2. In-session drift watcher restarts immediately when VRFMasterMoveSeq
//     advances between commits (and subsequent Apply at the same seq does not
//     redundantly restart).
//  3. In-session drift watcher restarts immediately when the VRF device's
//     kernel ifindex changes (VRF delete+recreate) under a stable slave ifindex.
func TestDHCPv4VRFMasterMoveSeqAndVRFIfindexDrift19388(t *testing.T) {
	t.Run("apply-restarts-moved-interface-only", func(t *testing.T) {
		var mu sync.Mutex
		serverBinds := map[string]int{}
		bindCh := make(chan string, 16)
		m := testManager(func(_ context.Context, ifaceName string, _ bool, broadcast bool, _ *net.UDPAddr) (net.PacketConn, error) {
			if !broadcast {
				mu.Lock()
				serverBinds[ifaceName]++
				mu.Unlock()
				bindCh <- ifaceName
			}
			return newFakeConn(), nil
		})
		m.ifindexCheck = 0 // isolate Apply-path trigger
		m.SetVRFDeviceResolver(func(ref string) string {
			if ref == "eth0" {
				return "vrf-a"
			}
			return "vrf-b"
		})
		var seqA, seqB atomic.Uint64
		seqA.Store(1)
		seqB.Store(1)
		m.SetVRFMasterMoveSeqResolver(func(kernel string) uint64 {
			if kernel == "eth0" {
				return seqA.Load()
			}
			return seqB.Load()
		})
		cfg := &config.DHCPRelayConfig{
			ServerGroups: map[string]*config.DHCPRelayServerGroup{
				"sg": {Name: "sg", Servers: []string{"192.0.2.1"}},
			},
			Groups: map[string]*config.DHCPRelayGroup{
				"g": {Name: "g", ActiveServerGroup: "sg", Interfaces: []string{"eth0", "eth1"}},
			},
		}
		if err := m.Apply(context.Background(), cfg); err != nil {
			t.Fatalf("Apply #1: %v", err)
		}
		defer m.Stop()
		for i := 0; i < 2; i++ {
			select {
			case <-bindCh:
			case <-time.After(2 * time.Second):
				t.Fatalf("timed out waiting for initial bind #%d", i+1)
			}
		}

		// Advance VRFMasterMoveSeq only for eth0.
		seqA.Store(2)
		if err := m.Apply(context.Background(), cfg); err != nil {
			t.Fatalf("Apply #2: %v", err)
		}
		select {
		case dev := <-bindCh:
			if dev != "vrf-a" {
				t.Fatalf("restarted VRF = %q, want vrf-a", dev)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("Apply did not restart eth0 after VRFMasterMoveSeq advanced")
		}
		mu.Lock()
		gotA, gotB := serverBinds["vrf-a"], serverBinds["vrf-b"]
		mu.Unlock()
		if gotA != 2 || gotB != 1 {
			t.Fatalf("server binds = (vrf-a=%d, vrf-b=%d), want (2, 1)", gotA, gotB)
		}
	})

	t.Run("in-session-move-seq-and-vrf-ifindex-drift", func(t *testing.T) {
		bindCh := make(chan string, 16)
		m := testManager(func(_ context.Context, ifaceName string, _ bool, broadcast bool, _ *net.UDPAddr) (net.PacketConn, error) {
			if !broadcast {
				bindCh <- ifaceName
			}
			return newFakeConn(), nil
		})
		m.ifindexCheck = time.Millisecond
		var vrfIdx atomic.Int64
		vrfIdx.Store(50)
		m.resolveIfindex = func(name string) (int, error) {
			if name == "vrf-t" {
				return int(vrfIdx.Load()), nil
			}
			return 10, nil // slave ifindex stays constant
		}
		var moveSeq atomic.Uint64
		moveSeq.Store(1)
		m.SetVRFDeviceResolver(func(string) string { return "vrf-t" })
		m.SetVRFMasterMoveSeqResolver(func(string) uint64 { return moveSeq.Load() })

		cfg := singleInterfaceConfig()
		if err := m.Apply(context.Background(), cfg); err != nil {
			t.Fatalf("Apply: %v", err)
		}
		defer m.Stop()
		select {
		case dev := <-bindCh:
			if dev != "vrf-t" {
				t.Fatalf("initial server bind = %q, want vrf-t", dev)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for initial bind")
		}

		// 1. VRF device delete+recreate (vrf-t ifindex 50 -> 99, slave stays 10).
		vrfIdx.Store(99)
		select {
		case dev := <-bindCh:
			if dev != "vrf-t" {
				t.Fatalf("rebind after VRF ifindex drift = %q, want vrf-t", dev)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("session did not rebuild after VRF device ifindex drift")
		}

		// 2. VRFMasterMoveSeq advance (1 -> 2) between commits.
		moveSeq.Store(2)
		select {
		case dev := <-bindCh:
			if dev != "vrf-t" {
				t.Fatalf("rebind after VRFMasterMoveSeq = %q, want vrf-t", dev)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("session did not rebuild after VRFMasterMoveSeq advance")
		}

		// 3. Subsequent Apply at seq=2 must NOT redundantly restart: pin exact
		// relay pointer identity before vs after Apply (zero wall-clock sleep).
		m.mu.Lock()
		beforeRelay := m.relays["ge-0-0-0"]
		m.mu.Unlock()
		if beforeRelay == nil {
			t.Fatal("expected running relay for ge-0-0-0 before idempotent Apply")
		}
		if err := m.Apply(context.Background(), cfg); err != nil {
			t.Fatalf("idempotent Apply: %v", err)
		}
		m.mu.Lock()
		afterRelay := m.relays["ge-0-0-0"]
		m.mu.Unlock()
		if afterRelay != beforeRelay {
			t.Fatal("unexpected redundant restart on Apply after in-session rebuild (relay instance replaced)")
		}
		if len(bindCh) != 0 {
			t.Fatalf("unexpected extra server bind queued after idempotent Apply: len=%d", len(bindCh))
		}
	})
}

// TestDHCPv6VRFScopedGUAAndLinkLocalDispatcher19388 pins both DHCPv6 VRF paths:
//  1. GUA/ULA relay passes vrfDevice into openSockets and reports VRFDevice in Stats().
//  2. Link-local relay registers on a per-VRF reply dispatcher (opening a
//     vrfDevice-scoped shared socket) isolated from the default-VRF dispatcher.
//  3. VRFMasterMoveSeq / VRF ifindex drift rebuilds the DHCPv6 session and
//     closes the stale per-VRF shared server socket.
func TestDHCPv6VRFScopedGUAAndLinkLocalDispatcher19388(t *testing.T) {
	t.Run("gua-vrf-scope-and-move-seq", func(t *testing.T) {
		type v6Bind struct {
			iface string
			vrf   string
		}
		bindCh := make(chan v6Bind, 8)
		m := NewManager()
		defer m.Stop()
		m.v6.retryInterval = time.Millisecond
		m.v6.ifindexCheck = time.Millisecond
		var vrfIdx atomic.Int64
		vrfIdx.Store(70)
		m.v6.resolveIfindex = func(name string) (int, error) {
			if name == "vrf-red" {
				return int(vrfIdx.Load()), nil
			}
			return 11, nil
		}
		m.v6.resolveLink = func(string) (net.IP, error) {
			return net.ParseIP("2001:db8:1::1"), nil
		}
		m.v6.newConnVRF = func(_ context.Context, ifaceName, vrfDevice string, _ net.IP) (dhcpV6Sockets, error) {
			client := newFakeDHCPV6Conn()
			server := newFakeConn()
			client.iface = &net.Interface{Name: ifaceName, Index: 11}
			client.group = &net.UDPAddr{IP: net.ParseIP(dhcpv6RelayMulticast)}
			bindCh <- v6Bind{iface: ifaceName, vrf: vrfDevice}
			return dhcpV6Sockets{client: client, server: server, iface: client.iface, group: client.group}, nil
		}
		var moveSeq atomic.Uint64
		moveSeq.Store(1)
		m.SetIfNameResolver(func(ref string) string { return "ge-0-0-0" })
		m.SetVRFDeviceResolver(func(ref string) string { return "vrf-red" })
		m.SetVRFMasterMoveSeqResolver(func(string) uint64 { return moveSeq.Load() })

		cfg := &config.DHCPRelayConfig{
			V6: &config.DHCPRelayV6Config{
				ServerGroups: map[string]*config.DHCPRelayV6ServerGroup{
					"sg6": {Name: "sg6", Servers: []string{"2001:db8:2::5"}},
				},
				Groups: map[string]*config.DHCPRelayV6Group{
					"g6": {Name: "g6", ActiveServerGroup: "sg6", Interfaces: []string{"ge-0/0/0.0"}},
				},
			},
		}
		if err := m.Apply(context.Background(), cfg); err != nil {
			t.Fatalf("Apply v6: %v", err)
		}
		select {
		case b := <-bindCh:
			if b.iface != "ge-0-0-0" || b.vrf != "vrf-red" {
				t.Fatalf("v6 openSockets = %+v, want {ge-0-0-0 vrf-red}", b)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for initial v6 bind")
		}
		stats := m.Stats()
		if len(stats) != 1 || stats[0].Family != "inet6" || stats[0].VRFDevice != "vrf-red" {
			t.Fatalf("v6 Stats = %+v, want Family=inet6 VRFDevice=vrf-red", stats)
		}

		// VRF device ifindex drift triggers immediate rebuild.
		vrfIdx.Store(88)
		select {
		case b := <-bindCh:
			if b.vrf != "vrf-red" {
				t.Fatalf("v6 rebind after VRF ifindex drift = %+v", b)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("v6 session did not rebuild after VRF device ifindex drift")
		}

		// VRFMasterMoveSeq advance triggers immediate rebuild.
		moveSeq.Store(2)
		select {
		case b := <-bindCh:
			if b.vrf != "vrf-red" {
				t.Fatalf("v6 rebind after move-seq = %+v", b)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("v6 session did not rebuild after VRFMasterMoveSeq advance")
		}
	})

	t.Run("link-local-per-vrf-shared-dispatcher-isolation", func(t *testing.T) {
		m := NewManager()
		defer m.Stop()
		m.v6.retryInterval = time.Millisecond
		m.v6.ifindexCheck = time.Millisecond
		var vrfIdx atomic.Int64
		vrfIdx.Store(60)
		m.v6.resolveIfindex = func(name string) (int, error) {
			if name == "vrf-red" {
				return int(vrfIdx.Load()), nil
			}
			return 12, nil
		}
		m.v6.resolveLink = func(string) (net.IP, error) {
			return net.ParseIP("fe80::1"), nil
		}
		vrfServerCh := make(chan *fakeConn, 8)
		var vrfOpened []string
		var openedMu sync.Mutex
		m.v6.newServerVRF = func(_ context.Context, vrfDevice string) (net.PacketConn, error) {
			openedMu.Lock()
			vrfOpened = append(vrfOpened, vrfDevice)
			openedMu.Unlock()
			c := newFakeConn()
			vrfServerCh <- c
			return c, nil
		}
		defaultServerOpened := atomic.Bool{}
		m.v6.replyDispatcher.newServer = func(context.Context) (net.PacketConn, error) {
			defaultServerOpened.Store(true)
			return newFakeConn(), nil
		}
		m.v6.newConnVRF = func(_ context.Context, ifaceName, _ string, _ net.IP) (dhcpV6Sockets, error) {
			client := newFakeDHCPV6Conn()
			client.iface = &net.Interface{Name: ifaceName, Index: 12}
			client.group = &net.UDPAddr{IP: net.ParseIP(dhcpv6RelayMulticast)}
			return dhcpV6Sockets{client: client, serverShared: true, iface: client.iface, group: client.group}, nil
		}
		m.SetVRFDeviceResolver(func(string) string { return "vrf-red" })

		cfg := &config.DHCPRelayConfig{
			V6: &config.DHCPRelayV6Config{
				ServerGroups: map[string]*config.DHCPRelayV6ServerGroup{
					"sg6": {Name: "sg6", Servers: []string{"2001:db8:2::5"}},
				},
				Groups: map[string]*config.DHCPRelayV6Group{
					"g6": {Name: "g6", ActiveServerGroup: "sg6", Interfaces: []string{"eth0"}},
				},
			},
		}
		if err := m.Apply(context.Background(), cfg); err != nil {
			t.Fatalf("Apply link-local v6: %v", err)
		}
		var firstShared *fakeConn
		select {
		case firstShared = <-vrfServerCh:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for vrf-red shared server socket")
		}
		if defaultServerOpened.Load() {
			t.Fatal("link-local relay in vrf-red must NOT open the default-VRF shared server socket")
		}
		openedMu.Lock()
		gotDevs := append([]string(nil), vrfOpened...)
		openedMu.Unlock()
		if len(gotDevs) != 1 || gotDevs[0] != "vrf-red" {
			t.Fatalf("newServerVRF called with %v, want [vrf-red]", gotDevs)
		}
		// Default-VRF dispatcher has no target for eth0 (strict VRF isolation).
		m.v6.replyDispatcher.mu.Lock()
		defTargets := len(m.v6.replyDispatcher.targets)
		m.v6.replyDispatcher.mu.Unlock()
		if defTargets != 0 {
			t.Fatalf("default-VRF dispatcher targets = %d, want 0", defTargets)
		}

		// VRF device ifindex drift must close the stale vrf-red shared socket and reopen it.
		vrfIdx.Store(91)
		select {
		case secondShared := <-vrfServerCh:
			if secondShared == firstShared {
				t.Fatal("expected a new shared server socket after VRF ifindex drift")
			}
		case <-time.After(2 * time.Second):
			t.Fatal("vrf-red shared server socket did not rebind after VRF ifindex drift")
		}
		if !firstShared.isClosed() {
			t.Fatal("stale vrf-red shared server socket was not closed on VRF ifindex drift")
		}
	})
}

// TestDHCPv6GUAStartsBeforeLinkLocalVRFDispatcher19388 pins that when a GUA/ULA
// relay in a VRF starts BEFORE any link-local relay in that same VRF (so
// m.vrfReplyDispatchers[vrf] did not exist when runDHCPV6ServerLoop launched),
// a subsequent mismatched-IID Relay-Reply arriving on the GUA server socket
// dynamically resolves the lazily-created per-VRF dispatcher and forwards the
// reply to the link-local target instead of dropping it (#19388).
func TestDHCPv6GUAStartsBeforeLinkLocalVRFDispatcher19388(t *testing.T) {
	m := NewManager()
	defer m.Stop()
	m.v6.retryInterval = time.Millisecond
	m.v6.ifindexCheck = 0
	m.SetVRFDeviceResolver(func(string) string { return "vrf-red" })

	guaServer := newFakeConn()
	guaServer.srcAddr = &net.UDPAddr{IP: net.ParseIP("2001:db8:2::5"), Port: dhcpv6RelayPort}
	guaClient := newFakeDHCPV6Conn()
	llClient := newFakeDHCPV6Conn()
	llShared := newFakeConn()
	guaStarted := make(chan struct{}, 1)
	llStarted := make(chan struct{}, 1)

	m.v6.resolveLink = func(name string) (net.IP, error) {
		if name == "eth-gua" {
			return net.ParseIP("2001:db8:1::1"), nil
		}
		return net.ParseIP("fe80::1"), nil
	}
	m.v6.newServerVRF = func(context.Context, string) (net.PacketConn, error) {
		return llShared, nil
	}
	m.v6.newConnVRF = func(_ context.Context, ifaceName, _ string, _ net.IP) (dhcpV6Sockets, error) {
		if ifaceName == "eth-gua" {
			guaClient.iface = &net.Interface{Name: ifaceName, Index: 21}
			guaClient.group = &net.UDPAddr{IP: net.ParseIP(dhcpv6RelayMulticast)}
			guaStarted <- struct{}{}
			return dhcpV6Sockets{client: guaClient, server: guaServer, iface: guaClient.iface, group: guaClient.group}, nil
		}
		llClient.iface = &net.Interface{Name: ifaceName, Index: 22}
		llClient.group = &net.UDPAddr{IP: net.ParseIP(dhcpv6RelayMulticast)}
		llStarted <- struct{}{}
		return dhcpV6Sockets{client: llClient, serverShared: true, iface: llClient.iface, group: llClient.group}, nil
	}

	// Step 1: Start ONLY the GUA relay in vrf-red. vrfReplyDispatchers["vrf-red"] is nil.
	cfg1 := &config.DHCPRelayConfig{
		V6: &config.DHCPRelayV6Config{
			ServerGroups: map[string]*config.DHCPRelayV6ServerGroup{
				"sg6": {Name: "sg6", Servers: []string{"2001:db8:2::5"}},
			},
			Groups: map[string]*config.DHCPRelayV6Group{
				"g6": {Name: "g6", ActiveServerGroup: "sg6", Interfaces: []string{"eth-gua"}},
			},
		},
	}
	if err := m.Apply(context.Background(), cfg1); err != nil {
		t.Fatalf("Apply GUA-only: %v", err)
	}
	select {
	case <-guaStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("GUA relay did not start")
	}
	if d := m.v6.replyDispatcherSnapshotForVRF("vrf-red"); d != nil {
		t.Fatalf("precondition failed: vrf-red dispatcher should be nil before link-local relay starts")
	}

	// Step 2: Add link-local relay eth-ll in the SAME vrf-red (eth-gua stays running!).
	cfg2 := &config.DHCPRelayConfig{
		V6: &config.DHCPRelayV6Config{
			ServerGroups: map[string]*config.DHCPRelayV6ServerGroup{
				"sg6": {Name: "sg6", Servers: []string{"2001:db8:2::5"}},
			},
			Groups: map[string]*config.DHCPRelayV6Group{
				"g6": {Name: "g6", ActiveServerGroup: "sg6", Interfaces: []string{"eth-gua", "eth-ll"}},
			},
		},
	}
	if err := m.Apply(context.Background(), cfg2); err != nil {
		t.Fatalf("Apply GUA+LL: %v", err)
	}
	select {
	case <-llStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("link-local relay did not start")
	}
	// Wait until eth-ll has registered in vrf-red's dispatcher.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if d := m.v6.replyDispatcherSnapshotForVRF("vrf-red"); d != nil {
			d.mu.Lock()
			ok := len(d.targets["eth-ll"]) == 1
			d.mu.Unlock()
			if ok {
				break
			}
		}
		time.Sleep(5 * time.Millisecond)
	}

	// Arm a pending request on eth-ll and deliver its Relay-Reply to eth-gua's serverConn.
	m.v6.mu.Lock()
	llRelay := m.v6.relays["eth-ll"]
	guaRelay := m.v6.relays["eth-gua"]
	m.v6.mu.Unlock()
	if llRelay == nil || guaRelay == nil {
		t.Fatal("expected both eth-gua and eth-ll relays running")
	}
	inner := newDHCPV6TestMessage(t)
	armDHCPV6Reply(t, llRelay, inner)
	inner.(*dhcpv6.Message).MessageType = dhcpv6.MessageTypeAdvertise
	reply := &dhcpv6.RelayMessage{
		MessageType: dhcpv6.MessageTypeRelayReply,
		HopCount:    1,
		LinkAddr:    net.ParseIP("fe80::1"),
		PeerAddr:    net.ParseIP("fe80::99"),
	}
	reply.AddOption(dhcpv6.OptInterfaceID([]byte("eth-ll")))
	reply.AddOption(dhcpv6.OptRelayMessage(inner))

	guaServer.push(reply.ToBytes())

	// Wait for eth-ll's client socket to receive the decapsulated Advertise.
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if llRelay.repliesForwarded.Load() == 1 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if llRelay.repliesForwarded.Load() != 1 {
		t.Fatalf("eth-ll repliesForwarded = %d (gua droppedIID = %d), want 1 forwarded via lazily-created vrf-red dispatcher",
			llRelay.repliesForwarded.Load(), guaRelay.repliesDroppedIID.Load())
	}
	if guaRelay.repliesDroppedIID.Load() != 0 {
		t.Fatalf("eth-gua repliesDroppedIID = %d, want 0", guaRelay.repliesDroppedIID.Load())
	}
}

// TestDHCPv6ReplyDispatcherVRFIfindexLifecycle19388 pins three dispatcher VRF
// lifecycle invariants:
//  1. A new link-local relay registering after VRF ifindex change replaces the
//     stale shared server socket instead of inheriting it.
//  2. Once the dispatcher socket is rebound to the new VRF ifindex, a second
//     relay's stale drift tick (closeStaleServerIfBoundTo(oldIdx)) is a no-op.
//  3. Default-VRF (vrfDevice == "") VRFMasterMoveSeq advance does NOT close
//     the default-VRF m.replyDispatcher socket.
func TestDHCPv6ReplyDispatcherVRFIfindexLifecycle19388(t *testing.T) {
	t.Run("register-replaces-stale-and-second-drift-is-noop", func(t *testing.T) {
		var vrfIdx atomic.Int64
		vrfIdx.Store(60)
		var opened []*fakeConn
		var openMu sync.Mutex
		d := &dhcpV6ReplyDispatcher{
			vrfDevice: "vrf-red",
			resolveIfindex: func(name string) (int, error) {
				if name == "vrf-red" {
					return int(vrfIdx.Load()), nil
				}
				return 0, errors.New("unknown")
			},
			targets: make(map[string][]*dhcpV6ReplyTarget),
			newServer: func(context.Context) (net.PacketConn, error) {
				c := newFakeConn()
				openMu.Lock()
				opened = append(opened, c)
				openMu.Unlock()
				return c, nil
			},
		}
		r1 := &dhcpV6Relay{ifaceName: "ll-1", kernelName: "eth1", vrfDevice: "vrf-red"}
		r2 := &dhcpV6Relay{ifaceName: "ll-2", kernelName: "eth2", vrfDevice: "vrf-red"}
		allowed := []*net.UDPAddr{{IP: net.ParseIP("2001:db8:2::5"), Port: dhcpv6RelayPort}}

		_, rel1, err := d.register(context.Background(), r1, newFakeConn(), allowed, []byte("ll-1"))
		if err != nil {
			t.Fatalf("register r1: %v", err)
		}
		defer rel1()

		openMu.Lock()
		firstSrv := opened[0]
		openMu.Unlock()

		// VRF device recreated with new ifindex 91; r2 registers before r1's ticker fires.
		vrfIdx.Store(91)
		_, rel2, err := d.register(context.Background(), r2, newFakeConn(), allowed, []byte("ll-2"))
		if err != nil {
			t.Fatalf("register r2: %v", err)
		}
		defer rel2()

		openMu.Lock()
		if len(opened) != 2 {
			openMu.Unlock()
			t.Fatalf("opened sockets = %d, want 2 (register must replace stale socket)", len(opened))
		}
		secondSrv := opened[1]
		openMu.Unlock()
		if !firstSrv.isClosed() {
			t.Fatal("stale first shared socket was not closed when r2 registered on new VRF ifindex")
		}
		if secondSrv.isClosed() {
			t.Fatal("replacement shared socket was unexpectedly closed")
		}

		// Now r1's delayed drift tick fires with old boundVRFIfindex=60.
		// Because dispatcher is already bound to 91, this MUST be a no-op.
		d.closeStaleServerIfBoundTo(60)
		if secondSrv.isClosed() {
			t.Fatal("stale drift tick for old VRF ifindex 60 closed healthy socket already bound to 91")
		}
		// Similarly closeStaleServerIfVRFChanged sees live(91) == bound(91) -> no-op.
		d.closeStaleServerIfVRFChanged()
		if secondSrv.isClosed() {
			t.Fatal("closeStaleServerIfVRFChanged closed healthy socket already bound to 91")
		}
	})

	t.Run("default-vrf-move-seq-does-not-close-default-dispatcher", func(t *testing.T) {
		m := NewManager()
		defer m.Stop()
		m.v6.retryInterval = time.Millisecond
		m.v6.ifindexCheck = time.Millisecond
		m.v6.resolveIfindex = func(string) (int, error) { return 10, nil }
		m.v6.resolveLink = func(string) (net.IP, error) { return net.ParseIP("fe80::1"), nil }

		var defaultServerOpens atomic.Int32
		defaultSrv := newFakeConn()
		m.v6.replyDispatcher.newServer = func(context.Context) (net.PacketConn, error) {
			if defaultServerOpens.Add(1) == 1 {
				return defaultSrv, nil
			}
			return newFakeConn(), nil
		}
		// Register a persistent sibling default-VRF target so unregistering eth0
		// does not close the shared default socket on len(targets)==0.
		sibRelay := &dhcpV6Relay{ifaceName: "eth-sib", kernelName: "eth-sib"}
		_, relSib, err := m.v6.replyDispatcher.register(context.Background(), sibRelay, newFakeConn(),
			[]*net.UDPAddr{{IP: net.ParseIP("2001:db8:2::5"), Port: dhcpv6RelayPort}}, []byte("eth-sib"))
		if err != nil {
			t.Fatalf("register sibling: %v", err)
		}
		defer relSib()

		sessionCh := make(chan struct{}, 8)
		m.v6.newConnVRF = func(_ context.Context, ifaceName, _ string, _ net.IP) (dhcpV6Sockets, error) {
			c := newFakeDHCPV6Conn()
			c.iface = &net.Interface{Name: ifaceName, Index: 10}
			c.group = &net.UDPAddr{IP: net.ParseIP(dhcpv6RelayMulticast)}
			sessionCh <- struct{}{}
			return dhcpV6Sockets{client: c, serverShared: true, iface: c.iface, group: c.group}, nil
		}
		var moveSeq atomic.Uint64
		moveSeq.Store(1)
		m.SetVRFMasterMoveSeqResolver(func(string) uint64 { return moveSeq.Load() })

		cfg := &config.DHCPRelayConfig{
			V6: &config.DHCPRelayV6Config{
				ServerGroups: map[string]*config.DHCPRelayV6ServerGroup{
					"sg6": {Name: "sg6", Servers: []string{"2001:db8:2::5"}},
				},
				Groups: map[string]*config.DHCPRelayV6Group{
					"g6": {Name: "g6", ActiveServerGroup: "sg6", Interfaces: []string{"eth0"}},
				},
			},
		}
		if err := m.Apply(context.Background(), cfg); err != nil {
			t.Fatalf("Apply default-VRF link-local: %v", err)
		}
		select {
		case <-sessionCh:
		case <-time.After(2 * time.Second):
			t.Fatal("eth0 did not start")
		}
		// Advance moveSeq for default-VRF eth0: eth0 rebuilds, but the default-VRF
		// shared dispatcher socket MUST stay open for sibling eth-sib.
		moveSeq.Store(2)
		select {
		case <-sessionCh:
		case <-time.After(2 * time.Second):
			t.Fatal("eth0 did not rebuild after moveSeq advance")
		}
		if defaultSrv.isClosed() {
			t.Fatal("default-VRF shared dispatcher socket was spuriously closed on default-VRF VRFMasterMoveSeq advance")
		}
		if got := defaultServerOpens.Load(); got != 1 {
			t.Fatalf("default-VRF dispatcher opened %d times, want 1", got)
		}
	})
}

// TestRealSocketVRFBindAndRelay19388Netns proves #19388 end-to-end against a
// real Linux VRF (vrf-t, table 101) inside an isolated network namespace:
//
//  1. Unscoped giaddr:67 and [GUA]:547 binds fail with EADDRNOTAVAIL on a
//     VRF-enslaved veth, while SO_BINDTODEVICE=vrf-t succeeds for both.
//  2. Full DHCPv4 DORA (DISCOVER -> OFFER -> REQUEST -> ACK) completes inside
//     vrf-t with real defaultPacketConnFactory sockets.
//  3. Full DHCPv6 Solicit -> Advertise -> Request -> Reply (GUA link-address)
//     completes inside vrf-t with real defaultDHCPV6ConnFactoryVRF sockets.
//  4. DHCPv6 link-local-only fallback completes Solicit -> Advertise inside
//     vrf-t via the vrf-t-scoped shared [::]:547 dispatcher socket.
func TestRealSocketVRFBindAndRelay19388Netns(t *testing.T) {
	if os.Getenv(netnsChildEnv19388) == "1" {
		runRealSocketVRFBindAndRelayChild19388(t)
		return
	}
	cmd := testguard.ReexecCommand(t, "unshare", append(testguard.UnshareFlags("-rn"), os.Args[0],
		"-test.run", "^TestRealSocketVRFBindAndRelay19388Netns$", "-test.count=1", "-test.v")...)
	cmd.Env = append(os.Environ(), netnsChildEnv19388+"=1")
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "NETNS-CHILD-PASSED-19388") {
		t.Fatalf("netns child failed (%v):\n%s", err, out)
	}
}

func addAddrNoDAD19388(t *testing.T, link netlink.Link, cidr string) {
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

func setupVRFVeth19388(t *testing.T, vrf netlink.Link, routerIf, peerIf string,
	routerCIDRs []string, peerNS netns.NsHandle, peerCIDRs []string, peerRoutes []string) {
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
	if err := netlink.LinkSetMaster(rLink, vrf); err != nil {
		t.Fatalf("LinkSetMaster(%s -> %s): %v", routerIf, vrf.Attrs().Name, err)
	}
	for _, cidr := range routerCIDRs {
		addAddrNoDAD19388(t, rLink, cidr)
	}
	if err := netlink.LinkSetUp(rLink); err != nil {
		t.Fatalf("LinkSetUp(%s): %v", routerIf, err)
	}
	if err := testguard.InNetns(peerNS, func() error {
		pl, err := netlink.LinkByName(peerIf)
		if err != nil {
			return err
		}
		for _, cidr := range peerCIDRs {
			a, err := netlink.ParseAddr(cidr)
			if err != nil {
				return err
			}
			if a.IP.To4() == nil {
				a.Flags |= unix.IFA_F_NODAD
			}
			if err := netlink.AddrAdd(pl, a); err != nil {
				return err
			}
		}
		if err := netlink.LinkSetUp(pl); err != nil {
			return err
		}
		for _, spec := range peerRoutes {
			parts := strings.Split(spec, " via ")
			_, dst, err := net.ParseCIDR(parts[0])
			if err != nil {
				return err
			}
			gw := net.ParseIP(parts[1])
			if err := netlink.RouteAdd(&netlink.Route{
				LinkIndex: pl.Attrs().Index,
				Dst:       dst,
				Gw:        gw,
			}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("configure peer %s: %v", peerIf, err)
	}
}

func waitLinkLocalIPv619388(t *testing.T, ns netns.NsHandle, ifName string) net.IP {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		var found net.IP
		_ = testguard.InNetns(ns, func() error {
			link, err := netlink.LinkByName(ifName)
			if err != nil {
				return err
			}
			addrs, err := netlink.AddrList(link, netlink.FAMILY_V6)
			if err != nil {
				return err
			}
			for _, a := range addrs {
				if a.IP != nil && a.IP.IsLinkLocalUnicast() && a.Flags&unix.IFA_F_TENTATIVE == 0 {
					found = append(net.IP(nil), a.IP.To16()...)
					return nil
				}
			}
			return nil
		})
		if found != nil {
			return found
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for non-tentative link-local IPv6 on %s", ifName)
	return nil
}

func waitRouterLinkLocal19388(t *testing.T, ifName string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if ip, err := defaultDHCPV6LinkResolver(ifName); err == nil && ip != nil {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for IPv6 link-address on router %s", ifName)
}

func waitRelayV6Stat19388(t *testing.T, m *Manager, iface string, pred func(RelayStats) bool) RelayStats {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	var last RelayStats
	for time.Now().Before(deadline) {
		for _, s := range m.Stats() {
			if s.Family == "inet6" && s.Interface == iface {
				last = s
				if pred(s) {
					return s
				}
			}
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for inet6 %s stat predicate; last=%+v", iface, last)
	return last
}

func readRelayForward19388(t *testing.T, srv *net.UDPConn, rxBuf []byte, wantIID string, wantInner dhcpv6.MessageType, timeout time.Duration) (*dhcpv6.RelayMessage, *net.UDPAddr, bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		_ = srv.SetReadDeadline(deadline)
		rn, src, err := srv.ReadFromUDP(rxBuf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				return nil, nil, false
			}
			t.Fatalf("srvV6.ReadFromUDP: %v", err)
		}
		pkt, perr := dhcpv6.FromBytes(rxBuf[:rn])
		if perr != nil {
			continue
		}
		rm, ok := pkt.(*dhcpv6.RelayMessage)
		if !ok || rm.Type() != dhcpv6.MessageTypeRelayForward {
			continue
		}
		if string(rm.Options.InterfaceID()) != wantIID {
			continue
		}
		inner := rm.Options.RelayMessage()
		if inner == nil || inner.Type() != wantInner {
			continue
		}
		return rm, src, true
	}
	return nil, nil, false
}

func runRealSocketVRFBindAndRelayChild19388(t *testing.T) {
	if lo, err := netlink.LinkByName("lo"); err == nil {
		_ = netlink.LinkSetUp(lo)
	}

	// Create Linux VRF vrf-t (table 101).
	vrf := &netlink.Vrf{
		LinkAttrs: netlink.LinkAttrs{Name: "vrf-t"},
		Table:     101,
	}
	if err := netlink.LinkAdd(vrf); err != nil {
		t.Fatalf("LinkAdd(vrf-t): %v", err)
	}
	vrfLink, err := netlink.LinkByName("vrf-t")
	if err != nil {
		t.Fatalf("LinkByName(vrf-t): %v", err)
	}
	if err := netlink.LinkSetUp(vrfLink); err != nil {
		t.Fatalf("LinkSetUp(vrf-t): %v", err)
	}

	cliNS := createPeerNetns19285(t)
	srvNS := createPeerNetns19285(t)
	llNS := createPeerNetns19285(t)

	setupVRFVeth19388(t, vrfLink, "veth-cli", "veth-cli-p",
		[]string{"10.10.0.1/24", "2001:db8:10::1/64", "fe80::10:1/64"},
		cliNS, []string{"10.10.0.2/24", "2001:db8:10::2/64", "fe80::10:2/64"}, nil)
	setupVRFVeth19388(t, vrfLink, "veth-srv", "veth-srv-p",
		[]string{"192.0.2.2/24", "2001:db8:20::2/64", "fe80::20:2/64"},
		srvNS, []string{"192.0.2.1/24", "2001:db8:20::1/64", "fe80::20:1/64"},
		[]string{
			"10.10.0.0/24 via 192.0.2.2",
			"2001:db8:10::/64 via 2001:db8:20::2",
		})
	// Link-local-only client segment in vrf-t (no GUA/ULA on veth-ll).
	setupVRFVeth19388(t, vrfLink, "veth-ll", "veth-ll-p",
		[]string{"fe80::30:1/64"}, llNS, []string{"fe80::30:2/64"}, nil)

	waitRouterLinkLocal19388(t, "veth-ll")

	// 1. Kernel proof of the pre-fix failure vs VRF-scoped bind success.
	{
		if conn, err := defaultPacketConnFactory(context.Background(), "", true, false,
			&net.UDPAddr{IP: net.IPv4(10, 10, 0, 1), Port: relayPort}); err == nil {
			_ = conn.Close()
			t.Fatal("expected unscoped IPv4 giaddr:67 bind on VRF slave to fail with EADDRNOTAVAIL")
		} else if !errors.Is(err, unix.EADDRNOTAVAIL) {
			t.Fatalf("unscoped IPv4 bind error = %v, want EADDRNOTAVAIL", err)
		}

		if conn, err := defaultPacketConnFactory(context.Background(), "vrf-t", true, false,
			&net.UDPAddr{IP: net.IPv4(10, 10, 0, 1), Port: relayPort}); err != nil {
			t.Fatalf("VRF-scoped IPv4 giaddr:67 bind failed: %v", err)
		} else {
			_ = conn.Close()
		}

		gua := net.ParseIP("2001:db8:10::1")
		if socks, err := defaultDHCPV6ConnFactoryVRF(context.Background(), "veth-cli", "", gua); err == nil {
			closeDHCPV6Sockets(socks)
			t.Fatal("expected unscoped DHCPv6 [GUA]:547 bind on VRF slave to fail with EADDRNOTAVAIL")
		} else if !errors.Is(err, unix.EADDRNOTAVAIL) {
			t.Fatalf("unscoped DHCPv6 [GUA]:547 bind error = %v, want EADDRNOTAVAIL", err)
		}

		if socks, err := defaultDHCPV6ConnFactoryVRF(context.Background(), "veth-cli", "vrf-t", gua); err != nil {
			t.Fatalf("VRF-scoped DHCPv6 [GUA]:547 bind failed: %v", err)
		} else {
			closeDHCPV6Sockets(socks)
		}
	}

	// Open real upstream DHCPv4 and DHCPv6 server sockets inside srvNS.
	var srvV4, srvV6 *net.UDPConn
	if err := testguard.InNetns(srvNS, func() error {
		var err error
		srvV4, err = net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: relayPort})
		if err != nil {
			return err
		}
		srvV6, err = net.ListenUDP("udp6", &net.UDPAddr{IP: net.ParseIP("2001:db8:20::1"), Port: dhcpv6RelayPort})
		return err
	}); err != nil {
		t.Fatalf("listen upstream servers in srvNS: %v", err)
	}
	defer srvV4.Close()
	defer srvV6.Close()

	// Start production Manager with VRF resolver mapping veth-cli & veth-ll -> vrf-t.
	m := NewManager()
	m.retryInterval = 25 * time.Millisecond
	m.v6.retryInterval = 25 * time.Millisecond
	m.SetVRFDeviceResolver(func(ref string) string {
		if ref == "veth-cli" || ref == "veth-ll" {
			return "vrf-t"
		}
		return ""
	})
	cfg := &config.DHCPRelayConfig{
		ServerGroups: map[string]*config.DHCPRelayServerGroup{
			"sg4": {Name: "sg4", Servers: []string{"192.0.2.1"}},
		},
		Groups: map[string]*config.DHCPRelayGroup{
			"g4": {
				Name:              "g4",
				ActiveServerGroup: "sg4",
				Interfaces:        []string{"veth-cli"},
				AlwaysBroadcast:   true,
			},
		},
		V6: &config.DHCPRelayV6Config{
			ServerGroups: map[string]*config.DHCPRelayV6ServerGroup{
				"sg6": {Name: "sg6", Servers: []string{"2001:db8:20::1"}},
			},
			Groups: map[string]*config.DHCPRelayV6Group{
				"g6": {
					Name:              "g6",
					ActiveServerGroup: "sg6",
					Interfaces:        []string{"veth-cli", "veth-ll"},
				},
			},
		},
	}
	if err := m.Apply(context.Background(), cfg); err != nil {
		t.Fatalf("Manager.Apply: %v", err)
	}
	defer m.Stop()

	// Wait until DHCPv4 session has registered its ifindex.
	cliIf, err := net.InterfaceByName("veth-cli")
	if err != nil {
		t.Fatalf("InterfaceByName(veth-cli): %v", err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		m.mu.Lock()
		ok := m.sessionsByIfindex[cliIf.Index] != nil
		m.mu.Unlock()
		if ok {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	m.mu.Lock()
	v4Ready := m.sessionsByIfindex[cliIf.Index] != nil
	m.mu.Unlock()
	if !v4Ready {
		t.Fatal("DHCPv4 relay session inside vrf-t never bound")
	}

	// 2. Full DHCPv4 DORA (DISCOVER -> OFFER -> REQUEST -> ACK) inside vrf-t.
	var cliV4Rx *net.UDPConn
	if err := testguard.InNetns(cliNS, func() error {
		var err error
		cliV4Rx, err = net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: clientPort})
		return err
	}); err != nil {
		t.Fatalf("listen client UDP/68 in cliNS: %v", err)
	}
	defer cliV4Rx.Close()

	sendBroadcastV4 := func(pkt *dhcpv4.DHCPv4) {
		if err := testguard.InNetns(cliNS, func() error {
			lc := net.ListenConfig{
				Control: func(_, _ string, raw syscall.RawConn) error {
					var cerr error
					if err := raw.Control(func(fd uintptr) {
						cerr = setBroadcast(fd)
					}); err != nil {
						return err
					}
					return cerr
				},
			}
			pc, err := lc.ListenPacket(context.Background(), "udp4", "10.10.0.2:0")
			if err != nil {
				return err
			}
			defer pc.Close()
			_, err = pc.WriteTo(pkt.ToBytes(), &net.UDPAddr{IP: net.IPv4bcast, Port: relayPort})
			return err
		}); err != nil {
			t.Fatalf("send broadcast DHCPv4: %v", err)
		}
	}

	xid := dhcpv4.TransactionID{0x19, 0x38, 0x80, 0x01}
	mac := net.HardwareAddr{0x02, 0x19, 0x38, 0x80, 0x00, 0x01}

	discover, _ := dhcpv4.New()
	discover.OpCode = dhcpv4.OpcodeBootRequest
	discover.TransactionID = xid
	discover.ClientHWAddr = mac
	discover.SetBroadcast()
	discover.UpdateOption(dhcpv4.OptMessageType(dhcpv4.MessageTypeDiscover))
	sendBroadcastV4(discover)

	relayedDisc := readServerPkt19285(t, srvV4, 2*time.Second)
	if relayedDisc.MessageType() != dhcpv4.MessageTypeDiscover || !relayedDisc.GatewayIPAddr.Equal(net.IPv4(10, 10, 0, 1)) {
		t.Fatalf("relayed DISCOVER mismatch: type=%v giaddr=%v", relayedDisc.MessageType(), relayedDisc.GatewayIPAddr)
	}

	offer, _ := dhcpv4.NewReplyFromRequest(relayedDisc)
	offer.YourIPAddr = net.IPv4(10, 10, 0, 50)
	offer.SetBroadcast()
	offer.UpdateOption(dhcpv4.OptMessageType(dhcpv4.MessageTypeOffer))
	if _, err := srvV4.WriteToUDP(offer.ToBytes(), &net.UDPAddr{IP: net.IPv4(10, 10, 0, 1), Port: relayPort}); err != nil {
		t.Fatalf("send OFFER: %v", err)
	}

	rxBuf := make([]byte, readBufSize)
	_ = cliV4Rx.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _, err := cliV4Rx.ReadFromUDP(rxBuf)
	if err != nil {
		t.Fatalf("client did not receive OFFER in vrf-t: %v", err)
	}
	rxOffer, err := dhcpv4.FromBytes(rxBuf[:n])
	if err != nil || rxOffer.MessageType() != dhcpv4.MessageTypeOffer || !rxOffer.YourIPAddr.Equal(net.IPv4(10, 10, 0, 50)) {
		t.Fatalf("unexpected client OFFER: err=%v pkt=%v", err, rxOffer)
	}

	request, _ := dhcpv4.New()
	request.OpCode = dhcpv4.OpcodeBootRequest
	request.TransactionID = xid
	request.ClientHWAddr = mac
	request.SetBroadcast()
	request.UpdateOption(dhcpv4.OptMessageType(dhcpv4.MessageTypeRequest))
	sendBroadcastV4(request)

	relayedReq := readServerPkt19285(t, srvV4, 2*time.Second)
	if relayedReq.MessageType() != dhcpv4.MessageTypeRequest {
		t.Fatalf("relayed REQUEST type = %v", relayedReq.MessageType())
	}

	ack, _ := dhcpv4.NewReplyFromRequest(relayedReq)
	ack.YourIPAddr = net.IPv4(10, 10, 0, 50)
	ack.SetBroadcast()
	ack.UpdateOption(dhcpv4.OptMessageType(dhcpv4.MessageTypeAck))
	if _, err := srvV4.WriteToUDP(ack.ToBytes(), &net.UDPAddr{IP: net.IPv4(10, 10, 0, 1), Port: relayPort}); err != nil {
		t.Fatalf("send ACK: %v", err)
	}
	_ = cliV4Rx.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _, err = cliV4Rx.ReadFromUDP(rxBuf)
	if err != nil {
		t.Fatalf("client did not receive ACK in vrf-t: %v", err)
	}
	rxAck, err := dhcpv4.FromBytes(rxBuf[:n])
	if err != nil || rxAck.MessageType() != dhcpv4.MessageTypeAck || !rxAck.YourIPAddr.Equal(net.IPv4(10, 10, 0, 50)) {
		t.Fatalf("unexpected client ACK: err=%v pkt=%v", err, rxAck)
	}
	stV4 := waitRelayStat19285(t, m, "veth-cli", func(s RelayStats) bool { return s.RequestsRelayed == 2 && s.RepliesForwarded == 2 })
	if stV4.VRFDevice != "vrf-t" {
		t.Fatalf("v4 RelayStats.VRFDevice = %q, want vrf-t", stV4.VRFDevice)
	}

	// 3. Full DHCPv6 Solicit/Advertise + Request/Reply (GUA link-address) inside vrf-t.
	runDHCPv6Exchange := func(ns netns.NsHandle, peerIf string, wantLinkAddr net.IP, wantIID string, doRequest bool) {
		cliLL := waitLinkLocalIPv619388(t, ns, peerIf)
		var cliV6 *net.UDPConn
		if err := testguard.InNetns(ns, func() error {
			var err error
			cliV6, err = net.ListenUDP("udp6", &net.UDPAddr{IP: cliLL, Port: dhcpv6ClientPort, Zone: peerIf})
			return err
		}); err != nil {
			t.Fatalf("listen DHCPv6 client %s: %v", peerIf, err)
		}
		defer cliV6.Close()

		duid := &dhcpv6.DUIDLL{HWType: 1, LinkLayerAddr: net.HardwareAddr{0x02, 0x19, 0x38, 0x80, 0x06, byte(len(wantIID))}}
		sol, err := dhcpv6.NewSolicit(net.HardwareAddr{0x02, 0x19, 0x38, 0x80, 0x06, byte(len(wantIID))})
		if err != nil {
			t.Fatalf("NewSolicit: %v", err)
		}
		sol.UpdateOption(dhcpv6.OptClientID(duid))

		// Retry sending Solicit briefly in case v6 goroutine is still finishing JoinGroup.
		// Filter received Relay-Forw packets by wantIID + MessageTypeSolicit so stale
		// packets can never poison subsequent reads.
		var relayed6 *dhcpv6.RelayMessage
		var srvSrc *net.UDPAddr
		mcastDst := &net.UDPAddr{IP: net.ParseIP(dhcpv6RelayMulticast), Port: dhcpv6RelayPort, Zone: peerIf}
		for attempt := 0; attempt < 20; attempt++ {
			if _, err := cliV6.WriteToUDP(sol.ToBytes(), mcastDst); err != nil {
				t.Fatalf("send Solicit on %s: %v", peerIf, err)
			}
			if rm, src, ok := readRelayForward19388(t, srvV6, rxBuf, wantIID, dhcpv6.MessageTypeSolicit, 150*time.Millisecond); ok {
				relayed6 = rm
				srvSrc = src
				break
			}
		}
		if relayed6 == nil {
			t.Fatalf("upstream DHCPv6 server never received Relay-Forw for %s inside vrf-t", wantIID)
		}
		if wantLinkAddr != nil && !relayed6.LinkAddr.Equal(wantLinkAddr) {
			t.Fatalf("Relay-Forw LinkAddr = %v, want %v", relayed6.LinkAddr, wantLinkAddr)
		}
		if gotIID := string(relayed6.Options.InterfaceID()); gotIID != wantIID {
			t.Fatalf("Relay-Forw InterfaceID = %q, want %q", gotIID, wantIID)
		}

		// Reply with Advertise encapsulated in Relay-Reply back to srvSrc.
		// Echo the client's IA_NA option so the #10699 pending6 binding matches.
		innerSol := relayed6.Options.RelayMessage().(*dhcpv6.Message)
		adv, err := dhcpv6.NewAdvertiseFromSolicit(innerSol)
		if err != nil {
			t.Fatalf("NewAdvertiseFromSolicit: %v", err)
		}
		if iana := innerSol.Options.OneIANA(); iana != nil {
			adv.AddOption(&dhcpv6.OptIANA{IaId: iana.IaId})
		}
		adv.AddOption(dhcpv6.OptServerID(&dhcpv6.DUIDLL{HWType: 1, LinkLayerAddr: net.HardwareAddr{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee}}))
		relayAdv, err := dhcpv6.EncapsulateRelay(adv, dhcpv6.MessageTypeRelayReply, relayed6.LinkAddr, relayed6.PeerAddr)
		if err != nil {
			t.Fatalf("EncapsulateRelay(Advertise): %v", err)
		}
		relayAdv.AddOption(dhcpv6.OptInterfaceID(relayed6.Options.InterfaceID()))
		if _, err := srvV6.WriteToUDP(relayAdv.ToBytes(), srvSrc); err != nil {
			t.Fatalf("send Relay-Reply Advertise: %v", err)
		}

		_ = cliV6.SetReadDeadline(time.Now().Add(2 * time.Second))
		rn, _, err := cliV6.ReadFromUDP(rxBuf)
		if err != nil {
			t.Fatalf("client on %s did not receive Advertise in vrf-t: %v", peerIf, err)
		}
		rxAdv, err := dhcpv6.FromBytes(rxBuf[:rn])
		if err != nil || rxAdv.Type() != dhcpv6.MessageTypeAdvertise {
			t.Fatalf("unexpected client DHCPv6 response on %s: err=%v pkt=%v", peerIf, err, rxAdv)
		}

		if !doRequest {
			return
		}
		req, err := dhcpv6.NewRequestFromAdvertise(rxAdv.(*dhcpv6.Message))
		if err != nil {
			t.Fatalf("NewRequestFromAdvertise: %v", err)
		}
		if _, err := cliV6.WriteToUDP(req.ToBytes(), mcastDst); err != nil {
			t.Fatalf("send Request: %v", err)
		}
		rm2, srvSrc2, ok := readRelayForward19388(t, srvV6, rxBuf, wantIID, dhcpv6.MessageTypeRequest, 2*time.Second)
		if !ok {
			t.Fatalf("upstream DHCPv6 server did not receive Request Relay-Forw for %s", wantIID)
		}
		innerReq := rm2.Options.RelayMessage().(*dhcpv6.Message)
		rep, err := dhcpv6.NewReplyFromMessage(innerReq)
		if err != nil {
			t.Fatalf("NewReplyFromMessage: %v", err)
		}
		if iana := innerReq.Options.OneIANA(); iana != nil {
			rep.AddOption(&dhcpv6.OptIANA{IaId: iana.IaId})
		}
		relayRep, err := dhcpv6.EncapsulateRelay(rep, dhcpv6.MessageTypeRelayReply, rm2.LinkAddr, rm2.PeerAddr)
		if err != nil {
			t.Fatalf("EncapsulateRelay(Reply): %v", err)
		}
		relayRep.AddOption(dhcpv6.OptInterfaceID(rm2.Options.InterfaceID()))
		if _, err := srvV6.WriteToUDP(relayRep.ToBytes(), srvSrc2); err != nil {
			t.Fatalf("send Relay-Reply Reply: %v", err)
		}
		_ = cliV6.SetReadDeadline(time.Now().Add(2 * time.Second))
		rn, _, err = cliV6.ReadFromUDP(rxBuf)
		if err != nil {
			t.Fatalf("client did not receive DHCPv6 Reply in vrf-t: %v", err)
		}
		rxRep, err := dhcpv6.FromBytes(rxBuf[:rn])
		if err != nil || rxRep.Type() != dhcpv6.MessageTypeReply {
			t.Fatalf("unexpected client DHCPv6 Reply: err=%v pkt=%v", err, rxRep)
		}
	}

	// GUA link-address segment inside vrf-t: full Solicit/Advertise/Request/Reply.
	runDHCPv6Exchange(cliNS, "veth-cli-p", net.ParseIP("2001:db8:10::1"), "veth-cli", true)
	// Link-local-only segment inside vrf-t: shared per-VRF [::]:547 dispatcher.
	runDHCPv6Exchange(llNS, "veth-ll-p", nil, "veth-ll", false)

	// Poll Stats() boundedly (repliesForwarded.Add(1) runs after client.WriteTo returns).
	waitRelayV6Stat19388(t, m, "veth-cli", func(s RelayStats) bool {
		return s.VRFDevice == "vrf-t" && s.RequestsRelayed >= 2 && s.RepliesForwarded >= 2
	})
	waitRelayV6Stat19388(t, m, "veth-ll", func(s RelayStats) bool {
		return s.VRFDevice == "vrf-t" && s.RequestsRelayed >= 1 && s.RepliesForwarded >= 1
	})

	fmt.Println("NETNS-CHILD-PASSED-19388")
}
