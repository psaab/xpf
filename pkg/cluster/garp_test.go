package cluster

import (
	"net"
	"testing"
)

// Forwarding smoke tests for the one-release pkg/cluster -> pkg/l2announce
// aliases (#17325). Full packet-builder, burst-loop, and PrimaryIPv4 unit
// tests live in pkg/l2announce.

func TestSendGratuitousARP_IPv6Rejected(t *testing.T) {
	err := SendGratuitousARP("lo", net.ParseIP("::1"), 1)
	if err == nil {
		t.Error("expected error for IPv6 address")
	}
}

func TestSendGratuitousIPv6_IPv4Rejected(t *testing.T) {
	err := SendGratuitousIPv6("lo", net.ParseIP("10.0.1.1"), 1)
	if err == nil {
		t.Error("expected error for IPv4 address")
	}
}

func TestSendARPProbe_RejectsIPv6Sender(t *testing.T) {
	err := SendARPProbe("lo", net.ParseIP("2001:db8::1"), net.ParseIP("10.0.0.1"))
	if err == nil {
		t.Error("expected error for IPv6 sender")
	}
}

func TestSendARPProbe_RejectsIPv6Target(t *testing.T) {
	err := SendARPProbe("lo", net.ParseIP("10.0.0.100"), net.ParseIP("2001:db8::1"))
	if err == nil {
		t.Error("expected error for IPv6 target")
	}
}

// TestL2AnnounceForwardingAliases17325 exercises the remaining one-release
// forwarding wrappers in pkg/cluster/garp.go and pkg/cluster/announce.go so
// they stay compile- and call-verified while callers finish migrating to
// pkg/l2announce (#17325).
func TestL2AnnounceForwardingAliases17325(t *testing.T) {
	if _, err := PrimaryIPv4("no-such-iface-17325"); err == nil {
		t.Error("PrimaryIPv4 on nonexistent interface unexpectedly succeeded")
	}
	if err := SendNDSolicitationFromInterface("no-such-iface-17325", net.ParseIP("2001:db8::1")); err == nil {
		t.Error("SendNDSolicitationFromInterface on nonexistent interface unexpectedly succeeded")
	}
	if err := SendNDSolicitation("no-such-iface-17325", net.ParseIP("10.0.0.1"), net.ParseIP("10.0.0.2")); err == nil {
		t.Error("SendNDSolicitation with IPv4 target unexpectedly succeeded")
	}
	var gotIface string
	res := SendAnnounceTargets(
		[]AnnounceTarget{{Iface: "eth0", IP: net.ParseIP("10.0.0.1"), Kind: AnnounceVIP, Burst: 1}},
		func() bool { return true },
		AnnounceSender{
			GARP: func(iface string, _ net.IP, _ int, _ BurstStillValid) error {
				gotIface = iface
				return nil
			},
		},
	)
	if res.Sent != 1 || gotIface != "eth0" {
		t.Fatalf("SendAnnounceTargets forwarding = (Sent=%d, iface=%q), want (1, %q)", res.Sent, gotIface, "eth0")
	}
}
