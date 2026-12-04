package cluster

import (
	"log/slog"
	"net"

	"github.com/psaab/xpf/pkg/l2announce"
)

// One-release forwarding aliases/wrappers into the leaf pkg/l2announce package
// (#17325). New callers should import github.com/psaab/xpf/pkg/l2announce
// directly.

// BurstStillValid aliases l2announce.BurstStillValid (#2867/#17158/#17325).
type BurstStillValid = l2announce.BurstStillValid

// BurstSendErrors forwards to l2announce.BurstSendErrors (#2623/#17327/#17325).
func BurstSendErrors() uint64 { return l2announce.BurstSendErrors() }

// SendGratuitousARP forwards to l2announce.SendGratuitousARP (#17325).
func SendGratuitousARP(iface string, ip net.IP, count int) error {
	return l2announce.SendGratuitousARP(iface, ip, count)
}

// SendGratuitousARPBurstGated forwards to l2announce.SendGratuitousARPBurstGated (#17325).
func SendGratuitousARPBurstGated(iface string, ip net.IP, count int, stillValid BurstStillValid) error {
	return l2announce.SendGratuitousARPBurstGated(iface, ip, count, stillValid)
}

// SendARPProbe forwards to l2announce.SendARPProbe (#17325).
func SendARPProbe(iface string, senderIP, targetIP net.IP) error {
	return l2announce.SendARPProbe(iface, senderIP, targetIP)
}

// PrimaryIPv4 forwards to l2announce.PrimaryIPv4 (#17325).
func PrimaryIPv4(iface string) (net.IP, error) {
	return l2announce.PrimaryIPv4(iface)
}

// SendNDSolicitationFromInterface forwards to l2announce.SendNDSolicitationFromInterface (#17325).
func SendNDSolicitationFromInterface(iface string, targetIP net.IP) error {
	return l2announce.SendNDSolicitationFromInterface(iface, targetIP)
}

// SendGratuitousIPv6 forwards to l2announce.SendGratuitousIPv6 (#17325).
func SendGratuitousIPv6(iface string, ip net.IP, count int) error {
	return l2announce.SendGratuitousIPv6(iface, ip, count)
}

// SendGratuitousIPv6BurstGated forwards to l2announce.SendGratuitousIPv6BurstGated (#17325).
func SendGratuitousIPv6BurstGated(iface string, ip net.IP, count int, stillValid BurstStillValid) error {
	return l2announce.SendGratuitousIPv6BurstGated(iface, ip, count, stillValid)
}

// SendProxyGratuitousIPv6BurstGated forwards to l2announce.SendProxyGratuitousIPv6BurstGated (#17325).
func SendProxyGratuitousIPv6BurstGated(iface string, targetIP net.IP, count int, stillValid BurstStillValid) error {
	return l2announce.SendProxyGratuitousIPv6BurstGated(iface, targetIP, count, stillValid)
}

// SendNDSolicitation forwards to l2announce.SendNDSolicitation (#17325).
func SendNDSolicitation(iface string, sourceIP, targetIP net.IP) error {
	return l2announce.SendNDSolicitation(iface, sourceIP, targetIP)
}

// triggerGARP is called on transition to primary. Native VRRP handles
// GARP for VRRP-backed RETH interfaces, so this is a no-op.
//
// #1541 plan v3 — kept out of cluster.go so the heartbeat manager file stays
// focused on heartbeat orchestration, not L2 takeover hooks.
func (m *Manager) triggerGARP(rgID int) {
	slog.Info("cluster: primary transition", "rg", rgID)
}
