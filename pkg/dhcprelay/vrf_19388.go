package dhcprelay

import (
	"context"
	"fmt"
	"net"

	"golang.org/x/net/ipv6"
)

// vrf_19388.go — #19388: VRF-scoped server sockets and VRF master-change
// tracking for DHCPv4 and DHCPv6 relay on routing-instance (and management)
// interfaces.
//
// Under Linux L3MDEV semantics (without ip_nonlocal_bind), an address on a
// VRF-enslaved interface exists only in that VRF's local routing table. An
// unscoped bind to giaddr:67 (v4) or [linkAddr]:547 (v6 GUA/ULA) therefore
// fails with EADDRNOTAVAIL even when net.ipv4.udp_l3mdev_accept=1 (which only
// affects wildcard receive demux), and an unscoped [::]:547 shared socket
// (v6 link-local fallback) routes upstream Relay-Forw packets through the
// default table instead of the tenant VRF.
//
// Scoping the server-facing socket via SO_BINDTODEVICE to the interface's VRF
// master device (vrf-<instance> or vrf-mgmt) makes the VRF's local table
// authoritative for the bind and routes upstream traffic through that VRF,
// matching pkg/api/listener_vrf_16709.go (#16709) and pkg/snmp (#16781).

// SetVRFDeviceResolver installs the authored-interface -> Linux VRF master
// device resolver used by Apply to scope server-facing sockets (#19388).
// Returning "" means the interface lives in the default routing context
// (unscoped bind). A nil resolver leaves every relay unscoped (the pre-#19388
// default for standalone test managers).
func (m *Manager) SetVRFDeviceResolver(fn func(string) string) {
	m.mu.Lock()
	m.vrfDeviceResolverFn = fn
	v6 := m.v6
	m.mu.Unlock()
	if v6 != nil {
		v6.setVRFDeviceResolver(fn)
	}
}

func (m *Manager) vrfDeviceResolver() func(string) string {
	m.mu.Lock()
	fn := m.vrfDeviceResolverFn
	m.mu.Unlock()
	return fn
}

// SetVRFMasterMoveSeqResolver installs the kernel-device -> monotonic VRF
// master-move counter reader (routing.Manager.VRFMasterMoveSeq, #18597/#19388).
// When the counter advances for a relay's bound Linux device, both Apply and
// the in-session drift watcher restart that relay's session so sockets rebind
// cleanly inside the updated VRF master. A nil resolver disables move-seq
// tracking.
func (m *Manager) SetVRFMasterMoveSeqResolver(fn func(string) uint64) {
	m.mu.Lock()
	m.vrfMoveSeqFn = fn
	v6 := m.v6
	m.mu.Unlock()
	if v6 != nil {
		v6.setVRFMasterMoveSeqResolver(fn)
	}
}

func (m *Manager) vrfMasterMoveSeqResolver() func(string) uint64 {
	m.mu.Lock()
	fn := m.vrfMoveSeqFn
	m.mu.Unlock()
	return fn
}

func (m *Manager) vrfMasterMoveSeq(kernelName string) uint64 {
	fn := m.vrfMasterMoveSeqResolver()
	if fn == nil || kernelName == "" {
		return 0
	}
	return fn(kernelName)
}

func (m *dhcpV6Manager) setVRFDeviceResolver(fn func(string) string) {
	m.mu.Lock()
	m.vrfDeviceResolverFn = fn
	m.mu.Unlock()
}

func (m *dhcpV6Manager) vrfDeviceResolver() func(string) string {
	m.mu.Lock()
	fn := m.vrfDeviceResolverFn
	m.mu.Unlock()
	return fn
}

func (m *dhcpV6Manager) setVRFMasterMoveSeqResolver(fn func(string) uint64) {
	m.mu.Lock()
	m.vrfMoveSeqFn = fn
	m.mu.Unlock()
}

func (m *dhcpV6Manager) vrfMasterMoveSeqResolver() func(string) uint64 {
	m.mu.Lock()
	fn := m.vrfMoveSeqFn
	m.mu.Unlock()
	return fn
}

func (m *dhcpV6Manager) vrfMasterMoveSeq(kernelName string) uint64 {
	fn := m.vrfMasterMoveSeqResolver()
	if fn == nil || kernelName == "" {
		return 0
	}
	return fn(kernelName)
}

func applyVRFScopeToDesired(desired map[string]desiredRelay, resolveVRF func(string) string, moveSeq func(string) uint64) {
	if len(desired) == 0 || (resolveVRF == nil && moveSeq == nil) {
		return
	}
	for name, d := range desired {
		if resolveVRF != nil {
			vrfDev := resolveVRF(d.ifaceName)
			d.vrfDevice = vrfDev
			d.spec.vrfDevice = vrfDev
		}
		if moveSeq != nil {
			d.vrfMoveSeq = moveSeq(d.kernelName)
		}
		desired[name] = d
	}
}

func applyVRFScopeToDesiredV6(desired map[string]dhcpV6DesiredRelay, resolveVRF func(string) string, moveSeq func(string) uint64) {
	if len(desired) == 0 || (resolveVRF == nil && moveSeq == nil) {
		return
	}
	for name, d := range desired {
		if resolveVRF != nil {
			vrfDev := resolveVRF(d.ifaceName)
			d.vrfDevice = vrfDev
			d.spec.vrfDevice = vrfDev
		}
		if moveSeq != nil {
			d.vrfMoveSeq = moveSeq(d.kernelName)
		}
		desired[name] = d
	}
}

// defaultDHCPV6ConnFactoryVRF opens the client-facing UDP/547 socket bound to
// ifaceName (joining ff02::1:2) and, for non-link-local link addresses, the
// server-facing [linkAddr]:547 socket scoped to vrfDevice via SO_BINDTODEVICE
// ("" for default VRF, "vrf-<instance>" or "vrf-mgmt" for VRF-enslaved
// interfaces, #19388). Link-local relays mark serverShared=true so the caller
// registers with the per-VRF shared reply dispatcher.
func defaultDHCPV6ConnFactoryVRF(ctx context.Context, ifaceName, vrfDevice string, linkAddr net.IP) (dhcpV6Sockets, error) {
	clientListen := dhcpV6ListenConfig(ifaceName)
	clientRaw, err := clientListen.ListenPacket(ctx, "udp6", "[::]:547")
	if err != nil {
		return dhcpV6Sockets{}, err
	}
	udpClient, ok := clientRaw.(*net.UDPConn)
	if !ok {
		_ = clientRaw.Close()
		return dhcpV6Sockets{}, fmt.Errorf("DHCPv6 relay requires UDPConn, got %T", clientRaw)
	}
	iface, err := net.InterfaceByName(ifaceName)
	if err != nil {
		_ = udpClient.Close()
		return dhcpV6Sockets{}, err
	}
	client := &dhcpV6ClientSocket{PacketConn: udpClient, ipv6: ipv6.NewPacketConn(udpClient)}
	group := &net.UDPAddr{IP: net.ParseIP(dhcpv6RelayMulticast)}
	if err := client.JoinGroup(iface, group); err != nil {
		_ = client.Close()
		return dhcpV6Sockets{}, fmt.Errorf("join DHCPv6 relay multicast group: %w", err)
	}
	if linkAddr != nil && linkAddr.IsLinkLocalUnicast() {
		// Link-local relays use the per-VRF centralized route-selected receive
		// socket so Interface-ID, not SO_REUSEPORT, chooses the relay, while
		// scoping upstream egress and reply ingress to vrfDevice (#19388).
		return dhcpV6Sockets{client: client, serverShared: true, iface: iface, group: group}, nil
	}
	serverListen := dhcpV6ListenConfig(vrfDevice)
	serverAddr := dhcpV6UpstreamBindAddr(linkAddr, "", dhcpv6RelayPort)
	server, err := serverListen.ListenPacket(ctx, "udp6", serverAddr)
	if err != nil {
		_ = client.LeaveGroup(iface, group)
		_ = client.Close()
		return dhcpV6Sockets{}, err
	}
	return dhcpV6Sockets{client: client, server: server, iface: iface, group: group}, nil
}

func defaultDHCPV6ServerFactoryForVRF(vrfDevice string) func(context.Context) (net.PacketConn, error) {
	return func(ctx context.Context) (net.PacketConn, error) {
		listen := dhcpV6ListenConfig(vrfDevice)
		return listen.ListenPacket(ctx, "udp6",
			dhcpV6UpstreamBindAddr(nil, "", dhcpv6RelayPort))
	}
}

func (m *dhcpV6Manager) openSockets(ctx context.Context, ifaceName, vrfDevice string, linkAddr net.IP) (dhcpV6Sockets, error) {
	if m.newConn != nil {
		return m.newConn(ctx, ifaceName, linkAddr)
	}
	if m.newConnVRF != nil {
		return m.newConnVRF(ctx, ifaceName, vrfDevice, linkAddr)
	}
	return defaultDHCPV6ConnFactoryVRF(ctx, ifaceName, vrfDevice, linkAddr)
}

func (m *dhcpV6Manager) replyDispatcherForVRF(vrfDevice string) *dhcpV6ReplyDispatcher {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if vrfDevice == "" {
		if m.replyDispatcher == nil {
			m.replyDispatcher = newDHCPV6ReplyDispatcher()
		}
		return m.replyDispatcher
	}
	if m.vrfReplyDispatchers == nil {
		m.vrfReplyDispatchers = make(map[string]*dhcpV6ReplyDispatcher)
	}
	if d := m.vrfReplyDispatchers[vrfDevice]; d != nil {
		return d
	}
	d := &dhcpV6ReplyDispatcher{
		vrfDevice:      vrfDevice,
		resolveIfindex: m.resolveIfindex,
		targets:        make(map[string][]*dhcpV6ReplyTarget),
		newServer:      defaultDHCPV6ServerFactoryForVRF(vrfDevice),
	}
	if m.newServerVRF != nil {
		factory := m.newServerVRF
		d.newServer = func(ctx context.Context) (net.PacketConn, error) {
			return factory(ctx, vrfDevice)
		}
	}
	m.vrfReplyDispatchers[vrfDevice] = d
	return d
}

func (m *dhcpV6Manager) replyDispatcherSnapshotForVRF(vrfDevice string) *dhcpV6ReplyDispatcher {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if vrfDevice == "" {
		return m.replyDispatcher
	}
	return m.vrfReplyDispatchers[vrfDevice]
}

// allReplyDispatcherStatsLocked sums dispatcher pre-dispatch drops across the
// default-VRF dispatcher and every per-VRF dispatcher. Caller holds m.mu.
func (m *dhcpV6Manager) allReplyDispatcherStatsLocked() dhcpV6ReplyDispatcherStats {
	total := m.replyDispatcher.stats()
	for _, d := range m.vrfReplyDispatchers {
		s := d.stats()
		total.parse += s.parse
		total.emptyIID += s.emptyIID
		total.unknown += s.unknown
		total.ambiguous += s.ambiguous
		total.local += s.local
	}
	return total
}

// probeVRFIfindex resolves the dispatcher's VRF device ifindex outside d.mu.
// Returns 0 for default-VRF dispatchers or when lookup is unavailable/fails.
func (d *dhcpV6ReplyDispatcher) probeVRFIfindex() int {
	if d == nil || d.vrfDevice == "" || d.resolveIfindex == nil {
		return 0
	}
	idx, err := d.resolveIfindex(d.vrfDevice)
	if err != nil || idx <= 0 {
		return 0
	}
	return idx
}

// closeStaleServerIfBoundTo closes the dispatcher's current underlying UDP
// socket ONLY when it is a VRF-scoped dispatcher still bound to staleVRFIfindex
// (#19388). Once one relay triggers restart() and the new socket records the
// updated VRF ifindex, sibling relays' drift ticks become no-ops (preventing
// N-way churn), and default-VRF dispatchers (vrfDevice == "") are never closed.
func (d *dhcpV6ReplyDispatcher) closeStaleServerIfBoundTo(staleVRFIfindex int) {
	if d == nil || d.vrfDevice == "" || staleVRFIfindex <= 0 {
		return
	}
	d.mu.Lock()
	var srv net.PacketConn
	if d.server != nil && d.boundVRFIfindex == staleVRFIfindex {
		srv = d.server
	}
	d.mu.Unlock()
	if srv != nil {
		_ = srv.Close()
	}
}

// closeStaleServerIfVRFChanged probes the live VRF device ifindex and closes
// the VRF dispatcher's underlying UDP socket only when the VRF device's live
// ifindex differs from boundVRFIfindex (#19388). Default-VRF dispatchers
// (vrfDevice == "") are never touched.
func (d *dhcpV6ReplyDispatcher) closeStaleServerIfVRFChanged() {
	if d == nil || d.vrfDevice == "" {
		return
	}
	liveIdx := d.probeVRFIfindex()
	if liveIdx <= 0 {
		return
	}
	d.mu.Lock()
	var srv net.PacketConn
	if d.server != nil && d.boundVRFIfindex > 0 && d.boundVRFIfindex != liveIdx {
		srv = d.server
	}
	d.mu.Unlock()
	if srv != nil {
		_ = srv.Close()
	}
}
