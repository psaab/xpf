package l2announce

import (
	"net"
	"testing"
)

// TestSendAnnounceTargetsStopsRemainingVIPProbeAndRouterLLOnDemotion20438
// verifies that a mid-sweep abdication (stillValid flipping false) halts all
// remaining VIP first GARP/NA bursts, gateway ARP probes, router link-local
// NAs, and pool targets rather than sending them after demotion.
func TestSendAnnounceTargetsStopsRemainingVIPProbeAndRouterLLOnDemotion20438(t *testing.T) {
	targets := []AnnounceTarget{
		{
			Kind:    AnnounceVIP,
			Iface:   "ge-0-0-1",
			IP:      net.IPv4(10, 0, 1, 1),
			ProbeIP: net.IPv4(10, 0, 1, 254),
			Burst:   3,
		},
		{
			Kind:    AnnounceVIP,
			Iface:   "ge-0-0-1",
			IP:      net.IPv4(10, 0, 2, 1),
			ProbeIP: net.IPv4(10, 0, 2, 254),
			Burst:   3,
		},
		{
			Kind:  AnnounceVIP,
			Iface: "ge-0-0-1",
			IP:    net.ParseIP("2001:db8::1"),
			Burst: 3,
		},
		{
			Kind:  AnnounceRouterLL,
			Iface: "ge-0-0-1",
			IP:    net.ParseIP("fe80::1"),
			Burst: 3,
		},
		{
			Kind:  AnnouncePoolV4,
			Iface: "ge-0-0-1",
			IP:    net.IPv4(198, 51, 100, 10),
			Burst: 1,
		},
	}

	t.Run("demotion during first VIP GARP suppresses its gateway probe and all later targets", func(t *testing.T) {
		valid := true
		var garps, probes, nas, proxyNAs int
		sender := AnnounceSender{
			GARP: func(string, net.IP, int, BurstStillValid) error {
				garps++
				valid = false // demote during first VIP GARP
				return nil
			},
			Probe: func(string, net.IP, net.IP) error {
				probes++
				return nil
			},
			NA: func(string, net.IP, int, BurstStillValid) error {
				nas++
				return nil
			},
			ProxyNA: func(string, net.IP, int, BurstStillValid) error {
				proxyNAs++
				return nil
			},
		}

		res := SendAnnounceTargets(targets, func() bool { return valid }, sender)
		if garps != 1 {
			t.Fatalf("garps = %d, want 1 (second VIP GARP and pool GARP must not fire after demotion)", garps)
		}
		if probes != 0 || res.ProbeSucceeded {
			t.Fatalf("probes = %d ProbeSucceeded=%v, want 0/false after demotion before probe", probes, res.ProbeSucceeded)
		}
		if nas != 0 || proxyNAs != 0 {
			t.Fatalf("nas = %d proxyNAs = %d, want 0/0 after demotion", nas, proxyNAs)
		}
		if res.Sent != 1 {
			t.Fatalf("res.Sent = %d, want 1", res.Sent)
		}
	})

	t.Run("demotion after first VIP probe stops second VIP, v6 VIP, and router-LL NA", func(t *testing.T) {
		valid := true
		var garps, probes, nas int
		sender := AnnounceSender{
			GARP: func(string, net.IP, int, BurstStillValid) error {
				garps++
				return nil
			},
			Probe: func(string, net.IP, net.IP) error {
				probes++
				valid = false // demote right after first VIP's probe
				return nil
			},
			NA: func(string, net.IP, int, BurstStillValid) error {
				nas++
				return nil
			},
		}

		res := SendAnnounceTargets(targets, func() bool { return valid }, sender)
		if garps != 1 || probes != 1 || nas != 0 || res.Sent != 1 || !res.ProbeSucceeded {
			t.Fatalf("got garps=%d probes=%d nas=%d sent=%d probeOK=%v, want 1/1/0/1/true",
				garps, probes, nas, res.Sent, res.ProbeSucceeded)
		}
	})

	t.Run("demotion during v6 VIP NA stops router-LL NA", func(t *testing.T) {
		valid := true
		var nas int
		sender := AnnounceSender{
			GARP:  func(string, net.IP, int, BurstStillValid) error { return nil },
			Probe: func(string, net.IP, net.IP) error { return nil },
			NA: func(string, net.IP, int, BurstStillValid) error {
				nas++
				valid = false // demote during IPv6 VIP NA
				return nil
			},
		}

		_ = SendAnnounceTargets(targets, func() bool { return valid }, sender)
		if nas != 1 {
			t.Fatalf("nas = %d, want 1 (router-LL NA must not fire after demotion)", nas)
		}
	})

	t.Run("owned control sends all targets", func(t *testing.T) {
		var garps, probes, nas int
		sender := AnnounceSender{
			GARP:  func(string, net.IP, int, BurstStillValid) error { garps++; return nil },
			Probe: func(string, net.IP, net.IP) error { probes++; return nil },
			NA:    func(string, net.IP, int, BurstStillValid) error { nas++; return nil },
		}

		res := SendAnnounceTargets(targets, func() bool { return true }, sender)
		if garps != 3 || probes != 2 || nas != 2 || res.Sent != 5 || !res.ProbeSucceeded {
			t.Fatalf("owned control got garps=%d probes=%d nas=%d sent=%d probeOK=%v, want 3/2/2/5/true",
				garps, probes, nas, res.Sent, res.ProbeSucceeded)
		}
	})
}

// TestGatedBurstSendersAbortBeforeFirstFrameWhenAlreadyAbdicated20438 verifies
// that SendGratuitousARPBurstGated, SendGratuitousIPv6BurstGated, and
// SendProxyGratuitousIPv6BurstGated consult stillValid before opening sockets
// or emitting the immediate first frame.
func TestGatedBurstSendersAbortBeforeFirstFrameWhenAlreadyAbdicated20438(t *testing.T) {
	abdicated := func() bool { return false }
	// Nonexistent interface name proves the senders return early on !stillValid()
	// before even attempting net.InterfaceByName or raw socket opens.
	const missingIface = "xpf-nonexistent-20438"

	if err := SendGratuitousARPBurstGated(missingIface, net.IPv4(10, 0, 1, 1), 3, abdicated); err != nil {
		t.Fatalf("SendGratuitousARPBurstGated abdicated returned error: %v", err)
	}
	if err := SendGratuitousIPv6BurstGated(missingIface, net.ParseIP("2001:db8::1"), 3, abdicated); err != nil {
		t.Fatalf("SendGratuitousIPv6BurstGated abdicated returned error: %v", err)
	}
	if err := SendProxyGratuitousIPv6BurstGated(missingIface, net.ParseIP("2001:db8::2"), 3, abdicated); err != nil {
		t.Fatalf("SendProxyGratuitousIPv6BurstGated abdicated returned error: %v", err)
	}
}

// #20847: when ownership flips false between SendAnnounceTargets' outer check
// and the gated sender's first check, Sent must remain 0 with FirstErr == nil
// (proven via a missing interface name so no socket attempt occurs), while a
// successful send control still reports Sent == 1.
func TestSendAnnounceTargetsCancelledInsideSenderNotCountedAsSent_20847(t *testing.T) {
	const missingIface = "xpf-nonexistent-20847"

	t.Run("v4 pool target cancelled at sender gate", func(t *testing.T) {
		calls := 0
		stillValid := func() bool {
			calls++
			return calls == 1 // true at engine check, false at sender check
		}
		res := SendAnnounceTargets(
			[]AnnounceTarget{{Kind: AnnouncePoolV4, Iface: missingIface, IP: net.IPv4(198, 51, 100, 10), Burst: 1}},
			stillValid,
			AnnounceSender{GARP: SendGratuitousARPBurstGated},
		)
		if res.Sent != 0 || res.FirstErr != nil {
			t.Fatalf("cancelled v4 pool target got Sent=%d FirstErr=%v, want Sent=0 FirstErr=nil", res.Sent, res.FirstErr)
		}
	})

	t.Run("v6 pool target cancelled at sender gate", func(t *testing.T) {
		calls := 0
		stillValid := func() bool {
			calls++
			return calls == 1
		}
		res := SendAnnounceTargets(
			[]AnnounceTarget{{Kind: AnnouncePoolV6, Iface: missingIface, IP: net.ParseIP("2001:db8::10"), Burst: 1}},
			stillValid,
			AnnounceSender{ProxyNA: SendProxyGratuitousIPv6BurstGated},
		)
		if res.Sent != 0 || res.FirstErr != nil {
			t.Fatalf("cancelled v6 pool target got Sent=%d FirstErr=%v, want Sent=0 FirstErr=nil", res.Sent, res.FirstErr)
		}
	})

	t.Run("successful fake send control reports Sent=1", func(t *testing.T) {
		res := SendAnnounceTargets(
			[]AnnounceTarget{{Kind: AnnouncePoolV4, Iface: "ge-0-0-1", IP: net.IPv4(198, 51, 100, 10), Burst: 1}},
			func() bool { return true },
			AnnounceSender{GARP: func(string, net.IP, int, BurstStillValid) error { return nil }},
		)
		if res.Sent != 1 || res.FirstErr != nil {
			t.Fatalf("successful control got Sent=%d FirstErr=%v, want Sent=1 FirstErr=nil", res.Sent, res.FirstErr)
		}
	})
}
