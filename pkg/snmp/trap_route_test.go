package snmp

import (
	"errors"
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
)

func TestChooseTrapRoutingDevice(t *testing.T) {
	const mgmt = "vrf-mgmt"
	for _, tc := range []struct {
		name          string
		vrfDevice     string
		mainCand      trapRouteCandidate
		vrfCand       trapRouteCandidate
		wantDevice    string
		wantReachable bool
	}{
		{
			name:          "no management VRF configured uses main when reachable",
			vrfDevice:     "",
			mainCand:      trapRouteCandidate{reachable: true, prefixLen: 24},
			vrfCand:       trapRouteCandidate{reachable: true, prefixLen: 32},
			wantDevice:    "",
			wantReachable: true,
		},
		{
			name:          "no management VRF configured reports unreachable when main has no route",
			vrfDevice:     "",
			mainCand:      trapRouteCandidate{},
			wantDevice:    "",
			wantReachable: false,
		},
		{
			name:          "management-only target uses vrf-mgmt (#11427)",
			vrfDevice:     mgmt,
			mainCand:      trapRouteCandidate{},
			vrfCand:       trapRouteCandidate{reachable: true, prefixLen: 24},
			wantDevice:    mgmt,
			wantReachable: true,
		},
		{
			name:          "in-band-only target uses main (#19338)",
			vrfDevice:     mgmt,
			mainCand:      trapRouteCandidate{reachable: true, prefixLen: 24},
			vrfCand:       trapRouteCandidate{},
			wantDevice:    "",
			wantReachable: true,
		},
		{
			name:          "in-band connected /24 beats vrf-mgmt default /0 (#19338)",
			vrfDevice:     mgmt,
			mainCand:      trapRouteCandidate{reachable: true, prefixLen: 24},
			vrfCand:       trapRouteCandidate{reachable: true, prefixLen: 0},
			wantDevice:    "",
			wantReachable: true,
		},
		{
			name:          "in-band IPv6 /64 beats vrf-mgmt default /0",
			vrfDevice:     mgmt,
			mainCand:      trapRouteCandidate{reachable: true, prefixLen: 64},
			vrfCand:       trapRouteCandidate{reachable: true, prefixLen: 0},
			wantDevice:    "",
			wantReachable: true,
		},
		{
			name:          "mgmt connected /24 beats main default /0 (#11427)",
			vrfDevice:     mgmt,
			mainCand:      trapRouteCandidate{reachable: true, prefixLen: 0},
			vrfCand:       trapRouteCandidate{reachable: true, prefixLen: 24},
			wantDevice:    mgmt,
			wantReachable: true,
		},
		{
			name:          "equal default routes tie-break to vrf-mgmt (#11427 compatibility)",
			vrfDevice:     mgmt,
			mainCand:      trapRouteCandidate{reachable: true, prefixLen: 0},
			vrfCand:       trapRouteCandidate{reachable: true, prefixLen: 0},
			wantDevice:    mgmt,
			wantReachable: true,
		},
		{
			name:          "unreachable in both tables returns vrfDevice and reachable=false",
			vrfDevice:     mgmt,
			mainCand:      trapRouteCandidate{},
			vrfCand:       trapRouteCandidate{},
			wantDevice:    mgmt,
			wantReachable: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gotDev, gotReach := chooseTrapRoutingDevice(tc.vrfDevice, tc.mainCand, tc.vrfCand)
			if gotDev != tc.wantDevice || gotReach != tc.wantReachable {
				t.Fatalf("chooseTrapRoutingDevice(%q, %+v, %+v) = (%q, %v), want (%q, %v)",
					tc.vrfDevice, tc.mainCand, tc.vrfCand, gotDev, gotReach, tc.wantDevice, tc.wantReachable)
			}
		})
	}
}

func TestResolveTrapTargetAndDevice(t *testing.T) {
	origRoutes := lookupTrapRoutesFn
	origZone := lookupTrapZoneVRFMatchFn
	origIPs := lookupTrapIPsFn
	t.Cleanup(func() {
		lookupTrapRoutesFn = origRoutes
		lookupTrapZoneVRFMatchFn = origZone
		lookupTrapIPsFn = origIPs
	})

	routeTable := map[string][2]trapRouteCandidate{
		"192.0.2.2":       {{}, {reachable: true, prefixLen: 24}},
		"198.51.100.2":    {{reachable: true, prefixLen: 24}, {reachable: true, prefixLen: 0}},
		"2001:db8:178::2": {{reachable: true, prefixLen: 64}, {reachable: true, prefixLen: 0}},
		"2001:db8:192::2": {{reachable: true, prefixLen: 0}, {reachable: true, prefixLen: 64}},
		"203.0.113.99":    {{}, {}},
	}
	var routeCalls, zoneCalls, ipCalls int
	lookupTrapRoutesFn = func(ip net.IP, _ string) (trapRouteCandidate, trapRouteCandidate) {
		routeCalls++
		c := routeTable[ip.String()]
		return c[0], c[1]
	}
	lookupTrapZoneVRFMatchFn = func(zone, vrfDevice string) bool {
		zoneCalls++
		return zone == "fxp0" && vrfDevice == "vrf-mgmt"
	}
	lookupTrapIPsFn = func(host string, _ time.Duration) ([]net.IP, error) {
		ipCalls++
		switch host {
		case "dual.example":
			// First IP is unreachable, second is reachable in main.
			return []net.IP{net.ParseIP("203.0.113.99"), net.ParseIP("198.51.100.2")}, nil
		case "mgmt.example":
			return []net.IP{net.ParseIP("192.0.2.2")}, nil
		case "unroutable.example":
			return []net.IP{net.ParseIP("203.0.113.99")}, nil
		case "empty.example":
			return nil, nil
		default:
			return nil, errors.New("no such host")
		}
	}

	t.Run("no VRF skips route, zone, and DNS lookups and returns empty device", func(t *testing.T) {
		routeCalls, zoneCalls, ipCalls = 0, 0, 0
		for _, tc := range []struct {
			in, want string
		}{
			{"198.51.100.2", "198.51.100.2:162"},
			{"dual.example", "dual.example:162"},
			{"[fe80::2%fxp0]:162", "[fe80::2%fxp0]:162"},
		} {
			addr, dev, err := resolveTrapTargetAndDevice(tc.in, "")
			if err != nil || addr != tc.want || dev != "" {
				t.Fatalf("resolveTrapTargetAndDevice(%q, \"\") = (%q, %q, %v), want (%q, \"\", nil)", tc.in, addr, dev, err, tc.want)
			}
		}
		if routeCalls != 0 || zoneCalls != 0 || ipCalls != 0 {
			t.Fatalf("non-VRF lookups must be zero, got routeCalls=%d zoneCalls=%d ipCalls=%d", routeCalls, zoneCalls, ipCalls)
		}
	})

	t.Run("IPv4 in-band target overrides vrf-mgmt default", func(t *testing.T) {
		addr, dev, err := resolveTrapTargetAndDevice("198.51.100.2:1162", "vrf-mgmt")
		if err != nil || addr != "198.51.100.2:1162" || dev != "" {
			t.Fatalf("got (%q, %q, %v), want (198.51.100.2:1162, \"\", nil)", addr, dev, err)
		}
	})

	t.Run("IPv4 management target stays on vrf-mgmt", func(t *testing.T) {
		addr, dev, err := resolveTrapTargetAndDevice("192.0.2.2", "vrf-mgmt")
		if err != nil || addr != "192.0.2.2:162" || dev != "vrf-mgmt" {
			t.Fatalf("got (%q, %q, %v), want (192.0.2.2:162, vrf-mgmt, nil)", addr, dev, err)
		}
	})

	t.Run("IPv6 in-band literal selects main", func(t *testing.T) {
		addr, dev, err := resolveTrapTargetAndDevice("[2001:db8:178::2]", "vrf-mgmt")
		if err != nil || addr != "[2001:db8:178::2]:162" || dev != "" {
			t.Fatalf("v6 send got (%q, %q, %v), want ([2001:db8:178::2]:162, \"\", nil)", addr, dev, err)
		}
	})

	t.Run("IPv4-mapped IPv6 literal normalizes to IPv4 for route lookup", func(t *testing.T) {
		addr, dev, err := resolveTrapTargetAndDevice("[::ffff:198.51.100.2]", "vrf-mgmt")
		if err != nil || addr != "[::ffff:198.51.100.2]:162" || dev != "" {
			t.Fatalf("got (%q, %q, %v), want ([::ffff:198.51.100.2]:162, \"\", nil)", addr, dev, err)
		}
	})

	t.Run("IPv6 link-local zone follows interface VRF membership while global %zone uses FIB", func(t *testing.T) {
		zoneCalls = 0
		_, devMgmt, err := resolveTrapTargetAndDevice("[fe80::2%fxp0]:162", "vrf-mgmt")
		if err != nil || devMgmt != "vrf-mgmt" {
			t.Fatalf("fxp0 zone got (%q, %v), want (vrf-mgmt, nil)", devMgmt, err)
		}
		_, devTrust, err := resolveTrapTargetAndDevice("[fe80::2%trust0]:162", "vrf-mgmt")
		if err != nil || devTrust != "" {
			t.Fatalf("trust0 zone got (%q, %v), want (\"\", nil)", devTrust, err)
		}
		if zoneCalls != 2 {
			t.Fatalf("expected 2 zone calls for link-local targets, got %d", zoneCalls)
		}

		// Global IPv6 address with a bogus %trust0 suffix must NOT take the
		// zone branch and bypass the FIB; 2001:db8:192::2 is in vrf-mgmt.
		zoneCalls = 0
		_, devGlobal, err := resolveTrapTargetAndDevice("[2001:db8:192::2%trust0]:162", "vrf-mgmt")
		if err != nil || devGlobal != "vrf-mgmt" || zoneCalls != 0 {
			t.Fatalf("global IPv6 with bogus %%zone got (%q, %v, zoneCalls=%d), want (vrf-mgmt, nil, 0)", devGlobal, err, zoneCalls)
		}
	})

	t.Run("hostname picks first reachable IP and errors on empty IP list", func(t *testing.T) {
		addr, dev, err := resolveTrapTargetAndDevice("dual.example:162", "vrf-mgmt")
		if err != nil || addr != "198.51.100.2:162" || dev != "" {
			t.Fatalf("dual.example got (%q, %q, %v), want (198.51.100.2:162, \"\", nil)", addr, dev, err)
		}
		addr, dev, err = resolveTrapTargetAndDevice("mgmt.example", "vrf-mgmt")
		if err != nil || addr != "192.0.2.2:162" || dev != "vrf-mgmt" {
			t.Fatalf("mgmt.example got (%q, %q, %v), want (192.0.2.2:162, vrf-mgmt, nil)", addr, dev, err)
		}
		addr, dev, err = resolveTrapTargetAndDevice("unroutable.example", "vrf-mgmt")
		if err != nil || addr != "203.0.113.99:162" || dev != "vrf-mgmt" {
			t.Fatalf("unroutable.example got (%q, %q, %v), want (203.0.113.99:162, vrf-mgmt, nil)", addr, dev, err)
		}
		if _, _, err := resolveTrapTargetAndDevice("empty.example", "vrf-mgmt"); err == nil {
			t.Fatal("empty.example: expected error on empty IP slice, got nil")
		}
		if _, _, err := resolveTrapTargetAndDevice("missing.example", "vrf-mgmt"); err == nil {
			t.Fatal("missing.example: expected DNS lookup error, got nil")
		}
	})
}

func TestTrapWorkerDeferredV1SingleResolution19338(t *testing.T) {
	origRoutes := lookupTrapRoutesFn
	origIPs := lookupTrapIPsFn
	origSend := sendTrapOnVRFFn
	origAgentAddr := agentAddrForTargetOnVRFFn
	t.Cleanup(func() {
		lookupTrapRoutesFn = origRoutes
		lookupTrapIPsFn = origIPs
		sendTrapOnVRFFn = origSend
		agentAddrForTargetOnVRFFn = origAgentAddr
	})

	routeTable := map[string][2]trapRouteCandidate{
		"192.0.2.2":       {{}, {reachable: true, prefixLen: 24}},
		"198.51.100.2":    {{reachable: true, prefixLen: 24}, {reachable: true, prefixLen: 0}},
		"2001:db8:178::2": {{reachable: true, prefixLen: 64}, {reachable: true, prefixLen: 0}},
	}
	lookupTrapRoutesFn = func(ip net.IP, _ string) (trapRouteCandidate, trapRouteCandidate) {
		c := routeTable[ip.String()]
		return c[0], c[1]
	}

	t.Run("dual-stack hostname resolves once and emits 0.0.0.0 agent-addr for IPv6 egress", func(t *testing.T) {
		dnsCalls := 0
		lookupTrapIPsFn = func(host string, _ time.Duration) ([]net.IP, error) {
			dnsCalls++
			if host != "dualstack.example" {
				return nil, errors.New("unexpected host")
			}
			return []net.IP{net.ParseIP("2001:db8:178::2"), net.ParseIP("192.0.2.2")}, nil
		}
		var addrTarget, addrDev string
		agentAddrForTargetOnVRFFn = func(target, device string) [4]byte {
			addrTarget, addrDev = target, device
			// Delegate to real UDP4 probe: IPv6 literal yields 0.0.0.0.
			return agentAddrForTargetOnVRF(target, device)
		}
		var sentTarget, sentDev string
		var sentPkt []byte
		done := make(chan struct{}, 1)
		sendTrapOnVRFFn = func(target string, pkt []byte, device string) error {
			sentTarget, sentDev = target, device
			sentPkt = append([]byte(nil), pkt...)
			done <- struct{}{}
			return nil
		}

		a := NewAgentWithPaths(&config.SNMPConfig{
			TrapGroups: map[string]*config.SNMPTrapGroup{
				"v1g": {Name: "v1g", Targets: []string{"dualstack.example:162"}, Version: "v1"},
			},
		}, filepath.Join(t.TempDir(), "boots"), filepath.Join(t.TempDir(), "eid"))
		a.SetVRFDevice("vrf-mgmt")
		a.NotifyLinkUp(5, "trust0", true)
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			a.Stop()
			t.Fatal("timed out waiting for deferred v1 dual-stack send")
		}
		a.Stop()

		if dnsCalls != 1 {
			t.Fatalf("DNS lookups = %d, want 1 (single resolution for v1 agent-addr + send)", dnsCalls)
		}
		if addrTarget != "[2001:db8:178::2]:162" || addrDev != "" {
			t.Fatalf("agent-addr probe = (%q, %q), want ([2001:db8:178::2]:162, \"\")", addrTarget, addrDev)
		}
		if sentTarget != "[2001:db8:178::2]:162" || sentDev != "" {
			t.Fatalf("send target = (%q, %q), want ([2001:db8:178::2]:162, \"\")", sentTarget, sentDev)
		}
		if got := decodeAgentAddr9123(t, sentPkt); !got.Equal(net.IPv4zero) {
			t.Fatalf("v1 agent-addr for IPv6 egress = %v, want 0.0.0.0 (must not leak vrf-mgmt IPv4)", got)
		}
	})

	t.Run("round-robin hostname uses identical resolved IP and device for agent-addr and send", func(t *testing.T) {
		dnsCalls := 0
		lookupTrapIPsFn = func(host string, _ time.Duration) ([]net.IP, error) {
			dnsCalls++
			if dnsCalls == 1 {
				return []net.IP{net.ParseIP("198.51.100.2")}, nil
			}
			// A second lookup would flip to management VRF — must never run.
			return []net.IP{net.ParseIP("192.0.2.2")}, nil
		}
		var addrTarget, addrDev string
		agentAddrForTargetOnVRFFn = func(target, device string) [4]byte {
			addrTarget, addrDev = target, device
			if device == "" {
				return [4]byte{198, 51, 100, 1}
			}
			return [4]byte{192, 0, 2, 1}
		}
		var sentTarget, sentDev string
		var sentPkt []byte
		done := make(chan struct{}, 1)
		sendTrapOnVRFFn = func(target string, pkt []byte, device string) error {
			sentTarget, sentDev = target, device
			sentPkt = append([]byte(nil), pkt...)
			done <- struct{}{}
			return nil
		}

		a := NewAgentWithPaths(&config.SNMPConfig{
			TrapGroups: map[string]*config.SNMPTrapGroup{
				"v1g": {Name: "v1g", Targets: []string{"rr.example:162"}, Version: "v1"},
			},
		}, filepath.Join(t.TempDir(), "boots"), filepath.Join(t.TempDir(), "eid"))
		a.SetVRFDevice("vrf-mgmt")
		a.NotifyLinkUp(6, "trust0", true)
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			a.Stop()
			t.Fatal("timed out waiting for deferred v1 round-robin send")
		}
		a.Stop()

		if dnsCalls != 1 {
			t.Fatalf("DNS lookups = %d, want 1", dnsCalls)
		}
		if addrTarget != "198.51.100.2:162" || addrDev != "" || sentTarget != "198.51.100.2:162" || sentDev != "" {
			t.Fatalf("mismatch between agent-addr (%q, %q) and send (%q, %q)", addrTarget, addrDev, sentTarget, sentDev)
		}
		if got := decodeAgentAddr9123(t, sentPkt); !got.Equal(net.IPv4(198, 51, 100, 1)) {
			t.Fatalf("v1 agent-addr = %v, want 198.51.100.1", got)
		}
	})

	t.Run("empty DNS result drops deferred v1 without second dial or agent-addr probe", func(t *testing.T) {
		dnsCalls, addrCalls, sendCalls := 0, 0, 0
		dnsDone := make(chan struct{}, 1)
		lookupTrapIPsFn = func(string, time.Duration) ([]net.IP, error) {
			dnsCalls++
			dnsDone <- struct{}{}
			return nil, nil
		}
		agentAddrForTargetOnVRFFn = func(string, string) [4]byte {
			addrCalls++
			return [4]byte{}
		}
		sendTrapOnVRFFn = func(string, []byte, string) error {
			sendCalls++
			return nil
		}

		a := NewAgentWithPaths(&config.SNMPConfig{
			TrapGroups: map[string]*config.SNMPTrapGroup{
				"v1g": {Name: "v1g", Targets: []string{"empty.example:162"}, Version: "v1"},
			},
		}, filepath.Join(t.TempDir(), "boots"), filepath.Join(t.TempDir(), "eid"))
		a.SetVRFDevice("vrf-mgmt")
		a.NotifyLinkUp(7, "trust0", true)
		select {
		case <-dnsDone:
		case <-time.After(2 * time.Second):
			a.Stop()
			t.Fatal("timed out waiting for deferred v1 empty-DNS lookup")
		}
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			_, _, dropped := a.TrapStats()
			if dropped >= 1 {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		a.Stop()

		_, sent, dropped := a.TrapStats()
		if dnsCalls != 1 || addrCalls != 0 || sendCalls != 0 || sent != 0 || dropped != 1 {
			t.Fatalf("got dns=%d addr=%d send=%d sent=%d dropped=%d, want 1/0/0/0/1",
				dnsCalls, addrCalls, sendCalls, sent, dropped)
		}
	})
}
