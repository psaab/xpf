package frr

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
)

func shutdownWithdrawTestFixtures19109() (allOwned, partialRG1Owned, allDemoted *FullConfig) {
	resolve := func(ref string) string {
		switch ref {
		case "reth0.50":
			return "ge-0-0-2.50"
		case "ge-0/0/1.0":
			return "ge-0-0-1"
		case "ge-0/0/3.0":
			return "ge-0-0-3"
		case "ge-0/0/4.0":
			return "ge-0-0-4"
		case "lo0.0":
			return "lo0"
		default:
			return config.LinuxIfName(ref)
		}
	}
	nh := func(a, ifc string) []config.NextHopEntry { return []config.NextHopEntry{{Address: a, Interface: ifc}} }
	rethMap := map[string]string{"reth0": "ge-0-0-2"}
	v6Infer := map[string]map[string]string{
		"":         {"2001:db8:50::1": "reth0.50"},
		"vrf-BLUE": {"2001:db8:60::1": "reth0.50"},
	}

	// Node-local static kept in both AllOwned and AllDemoted (must be excluded).
	localStatic := &config.StaticRoute{Destination: "10.99.0.0/24", NextHops: nh("10.99.0.1", "ge-0/0/1.0")}
	// Owned statics: mix of #19122 IFNAME-class (must withdraw) and #19083/global-v6/Null0 (must exclude).
	ownedPlainV4 := &config.StaticRoute{Destination: "198.51.100.0/24", NextHops: nh("172.16.50.1", "")}
	ownedV4GwIf := &config.StaticRoute{Destination: "198.51.100.64/26", NextHops: nh("172.16.50.1", "reth0.50")}
	ownedV4IfOnly := &config.StaticRoute{Destination: "198.51.100.128/26", NextHops: nh("", "reth0.50")}
	ownedDiscard := &config.StaticRoute{Destination: "198.51.100.192/26", Discard: true}

	ownedGlobalV6 := &config.StaticRoute{Destination: "2001:db8:1::/64", NextHops: nh("2001:db8:50::1", "")}
	ownedLLV6 := &config.StaticRoute{Destination: "2001:db8:2::/64", NextHops: nh("fe80::1", "reth0.50")}
	ownedIfOnlyV6 := &config.StaticRoute{Destination: "2001:db8:3::/64", NextHops: nh("", "reth0.50")}

	vrfOwnedV4GwIf := &config.StaticRoute{Destination: "198.51.200.0/24", NextHops: nh("172.16.60.1", "reth0.50")}
	fwdOwnedV4IfOnly := &config.StaticRoute{Destination: "198.51.210.0/24", NextHops: nh("", "reth0.50")}

	allOwned = &FullConfig{
		ClusterMode:           true,
		RethMap:               rethMap,
		IPv6NextHopInterfaces: v6Infer,
		IfNameResolver:        resolve,
		StaticRoutes:          []*config.StaticRoute{localStatic, ownedPlainV4, ownedV4GwIf, ownedV4IfOnly, ownedDiscard},
		Inet6StaticRoutes:     []*config.StaticRoute{ownedGlobalV6, ownedLLV6, ownedIfOnlyV6},
		OSPF: &config.OSPFConfig{
			RouterID: "192.0.2.1",
			Areas: []*config.OSPFArea{{
				ID: "0.0.0.0",
				Interfaces: []*config.OSPFInterface{
					{Name: "reth0.50"},
					{Name: "ge-0/0/1.0"},
					{Name: "ge-0/0/9.0", Disable: true},
				},
			}},
		},
		OSPFv3: &config.OSPFv3Config{
			RouterID: "192.0.2.1",
			Areas: []*config.OSPFv3Area{{
				ID: "0.0.0.0",
				Interfaces: []*config.OSPFv3Interface{
					{Name: "reth0.50"},
					{Name: "ge-0/0/1.0"},
				},
			}},
		},
		ISIS: &config.ISISConfig{
			NET: "49.0001.0100.0000.0001.00",
			Interfaces: []*config.ISISInterface{
				{Name: "reth0.50"},
				{Name: "lo0.0"},
			},
		},
		BGP: &config.BGPConfig{
			LocalAS: 65000,
			Neighbors: []*config.BGPNeighbor{
				{Address: "172.16.50.2", PeerAS: 65001},
				{Address: "203.0.113.2", PeerAS: 65002},
				{Address: "2001:db8:99::2", PeerAS: 65003},
				{Address: "203.0.113.9", PeerAS: 65009, Disable: true},
				{Address: "203.0.113.10", PeerAS: 0},
			},
		},
		Instances: []InstanceConfig{
			{
				Name:         "BLUE",
				VRFName:      "vrf-BLUE",
				StaticRoutes: []*config.StaticRoute{vrfOwnedV4GwIf},
				OSPF: &config.OSPFConfig{
					RouterID: "192.0.2.10",
					Areas: []*config.OSPFArea{{
						ID:         "0.0.0.1",
						Interfaces: []*config.OSPFInterface{{Name: "ge-0/0/4.0"}},
					}},
				},
				RIP: &config.RIPConfig{
					Interfaces: []string{"ge-0/0/4.0"},
				},
				BGP: &config.BGPConfig{
					LocalAS: 65010,
					Neighbors: []*config.BGPNeighbor{
						{Address: "192.0.2.5", PeerAS: 65011},
					},
				},
			},
			{
				// Forwarding instance: statics participate, protocols NEVER participate.
				Name:         "FWD",
				TableID:      10,
				StaticRoutes: []*config.StaticRoute{fwdOwnedV4IfOnly},
				BGP: &config.BGPConfig{
					LocalAS:   65099,
					Neighbors: []*config.BGPNeighbor{{Address: "198.18.0.1", PeerAS: 65098}},
				},
			},
		},
	}

	// Partial RG1 ownership (RG0 standby): only RG1 RETH statics/peerings active.
	partialRG1Owned = &FullConfig{
		ClusterMode:           true,
		RethMap:               rethMap,
		IPv6NextHopInterfaces: v6Infer,
		IfNameResolver:        resolve,
		StaticRoutes:          []*config.StaticRoute{localStatic, ownedV4GwIf, ownedDiscard},
		BGP: &config.BGPConfig{
			LocalAS: 65000,
			Neighbors: []*config.BGPNeighbor{
				{Address: "172.16.50.2", PeerAS: 65001},
			},
		},
		Instances: []InstanceConfig{
			{Name: "BLUE", VRFName: "vrf-BLUE"},
			{Name: "FWD", TableID: 10},
		},
	}

	// AllDemoted retains only node-local statics and negative routes.
	allDemoted = &FullConfig{
		ClusterMode:           true,
		RethMap:               rethMap,
		IPv6NextHopInterfaces: v6Infer,
		IfNameResolver:        resolve,
		StaticRoutes:          []*config.StaticRoute{localStatic, ownedDiscard},
		Instances: []InstanceConfig{
			{Name: "BLUE", VRFName: "vrf-BLUE"},
			{Name: "FWD", TableID: 10},
		},
	}
	return allOwned, partialRG1Owned, allDemoted
}

// TestGracefulShutdownWithdrawFullBatchAndExclusions19109 pins the exact
// deterministic per-section batches (BGP -> IGP -> RIP -> IFNAME statics) for
// #19109 + #19122, verifies fail-closed render belt parity (#16865 NET-less
// IS-IS, #14398 keyless RIP auth), verifies excluded items never appear, and
// confirms frr.conf, WriteGeneration, UnconditionalWriteGeneration, and
// frr-reload.py remain untouched.
func TestGracefulShutdownWithdrawFullBatchAndExclusions19109(t *testing.T) {
	allOwned, _, allDemoted := shutdownWithdrawTestFixtures19109()
	confPath := filepath.Join(t.TempDir(), "frr.conf")
	exec := &RecordingExecutor{}
	m := NewForTest(confPath, exec)
	if err := m.ApplyFull(allOwned); err != nil {
		t.Fatalf("precondition ApplyFull: %v", err)
	}
	beforeConf, err := os.ReadFile(confPath)
	if err != nil {
		t.Fatalf("read frr.conf: %v", err)
	}
	beforeGen := m.WriteGeneration()
	beforeUGen := m.UnconditionalWriteGeneration()
	beforeReloads := exec.ReloadCalls

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	m.StopWithGracefulWithdraw(ctx, &GracefulShutdownWithdrawInput{
		AllOwned:       allOwned,
		PreResignOwned: allOwned,
		AllDemoted:     allDemoted,
	})

	batches := exec.ShutdownBatchesSnapshot()
	wantBatches := [][]string{
		// Section 1: BGP neighbors (highest-impact dynamic peerings first; NEVER `shutdown`)
		{
			"router bgp 65000",
			"no neighbor 172.16.50.2",
			"no neighbor 2001:db8:99::2",
			"no neighbor 203.0.113.2",
			"exit",
			"router bgp 65010 vrf vrf-BLUE",
			"no neighbor 192.0.2.5",
			"exit",
		},
		// Section 2: interface-mode IGPs (OSPFv2, OSPFv3, IS-IS)
		{
			"interface ge-0-0-1",
			"no ip ospf area 0.0.0.0",
			"no ipv6 ospf6 area 0.0.0.0",
			"exit",
			"interface ge-0-0-2.50",
			"no ip ospf area 0.0.0.0",
			"no ipv6 ospf6 area 0.0.0.0",
			"no ip router isis xpf",
			"no ipv6 router isis xpf",
			"exit",
			"interface ge-0-0-4",
			"no ip ospf area 0.0.0.1",
			"exit",
			"interface lo0",
			"no ip router isis xpf",
			"no ipv6 router isis xpf",
			"exit",
		},
		// Section 3: RIP
		{
			"router rip vrf vrf-BLUE",
			"no network ge-0-0-4",
			"exit",
		},
		// Section 4: #19122 IFNAME-class owned statics
		{
			"no ip route 198.51.100.128/26 ge-0-0-2.50 5",
			"no ip route 198.51.100.64/26 172.16.50.1 ge-0-0-2.50 5",
			"no ip route 198.51.200.0/24 172.16.60.1 ge-0-0-2.50 5 vrf vrf-BLUE",
			"no ip route 198.51.210.0/24 ge-0-0-2.50 5 table 10",
			"no ipv6 route 2001:db8:2::/64 fe80::1 ge-0-0-2.50 5",
			"no ipv6 route 2001:db8:3::/64 ge-0-0-2.50 5",
		},
	}
	if !reflect.DeepEqual(batches, wantBatches) {
		t.Fatalf("withdrawal batches mismatch:\n got: %q\nwant: %q", batches, wantBatches)
	}
	var flat []string
	for _, b := range batches {
		flat = append(flat, b...)
	}
	joined := strings.Join(flat, "\n")
	for _, forbidden := range []string{
		"shutdown",
		"198.51.100.0/24", // plain v4 NHT-covered
		"2001:db8:1::/64", // global v6 gw+ifname zebra-covered
		"198.51.100.192",  // Null0/discard
		"10.99.0.0/24",    // node-local non-HA static
		"203.0.113.9",     // disabled neighbor
		"203.0.113.10",    // remote-as 0 neighbor
		"198.18.0.1",      // forwarding-instance BGP
		"ge-0-0-9",        // disabled OSPF interface
	} {
		if strings.Contains(joined, forbidden) {
			t.Errorf("withdrawal batches unexpectedly contained %q:\n%s", forbidden, joined)
		}
	}
	if len(exec.ConfigBatchesSnapshot()) != 0 {
		t.Errorf("unexpected NHT ConfigBatches: %q", exec.ConfigBatchesSnapshot())
	}
	if len(exec.FastInstalls) != 0 {
		t.Errorf("unexpected FastInstalls: %q", exec.FastInstalls)
	}
	if exec.ReloadCalls != beforeReloads {
		t.Errorf("frr-reload.py calls moved from %d to %d during graceful stop", beforeReloads, exec.ReloadCalls)
	}
	if afterConf, _ := os.ReadFile(confPath); string(afterConf) != string(beforeConf) {
		t.Errorf("frr.conf was modified during StopWithGracefulWithdraw")
	}
	if m.WriteGeneration() != beforeGen || m.UnconditionalWriteGeneration() != beforeUGen {
		t.Errorf("write generations moved during StopWithGracefulWithdraw")
	}

	// Single-source render-belt parity: fail-closed NET-less IS-IS (#16865)
	// and keyless RIP auth (#14398) never render into frr.conf and therefore
	// must emit 0 withdrawal batches.
	beltExec := &RecordingExecutor{}
	beltMgr := NewForTest(filepath.Join(t.TempDir(), "frr-belt.conf"), beltExec)
	beltAll := &FullConfig{
		ClusterMode:    true,
		IfNameResolver: allOwned.IfNameResolver,
		ISIS: &config.ISISConfig{
			NET:        "", // invalid/missing NET -> #16865 fail-closed
			Interfaces: []*config.ISISInterface{{Name: "lo0.0"}},
		},
		RIP: &config.RIPConfig{
			AuthType:   "md5", // keyless auth -> #14398 fail-closed
			Interfaces: []string{"ge-0/0/3.0"},
		},
	}
	beltDemoted := &FullConfig{ClusterMode: true}
	if err := beltMgr.ApplyFull(beltAll); err != nil {
		t.Fatalf("ApplyFull(beltAll): %v", err)
	}
	beltMgr.StopWithGracefulWithdraw(ctx, &GracefulShutdownWithdrawInput{
		AllOwned:       beltAll,
		PreResignOwned: beltAll,
		AllDemoted:     beltDemoted,
	})
	if got := beltExec.ShutdownBatchesSnapshot(); len(got) != 0 {
		t.Fatalf("fail-closed withheld protocols emitted withdrawal batches %q, want 0", got)
	}

	// Default-VRF RIP (without same-table IS-IS #17735 conflict) withdraws cleanly.
	ripAll := &FullConfig{
		ClusterMode:    true,
		IfNameResolver: allOwned.IfNameResolver,
		RIP:            &config.RIPConfig{Interfaces: []string{"reth0.50", "ge-0/0/3.0"}},
	}
	ripDemoted := &FullConfig{ClusterMode: true}
	ripExec := &RecordingExecutor{}
	ripMgr := NewForTest(filepath.Join(t.TempDir(), "frr-rip.conf"), ripExec)
	if err := ripMgr.ApplyFull(ripAll); err != nil {
		t.Fatalf("ApplyFull(ripAll): %v", err)
	}
	ripMgr.StopWithGracefulWithdraw(ctx, &GracefulShutdownWithdrawInput{
		AllOwned:       ripAll,
		PreResignOwned: ripAll,
		AllDemoted:     ripDemoted,
	})
	ripBatches := ripExec.ShutdownBatchesSnapshot()
	wantRIP := [][]string{{"router rip", "no network ge-0-0-2.50", "no network ge-0-0-3", "exit"}}
	if !reflect.DeepEqual(ripBatches, wantRIP) {
		t.Fatalf("default-VRF RIP withdrawal = %q, want %q", ripBatches, wantRIP)
	}
}

// TestGracefulShutdownWithdrawCleanVsDegradedStandby19109 verifies:
//   - a clean peered standby (PreResignOwned == AllDemoted, clean frr.conf)
//     runs 0 withdrawal batches;
//   - a partial-RG owner only withdraws its own RG's items (not unowned RG0);
//   - a degraded standby withdraws AllOwned \ AllDemoted across isolated
//     section batches;
//   - a vtysh failure in an earlier section batch never aborts subsequent
//     section batches in degraded mode.
func TestGracefulShutdownWithdrawCleanVsDegradedStandby19109(t *testing.T) {
	allOwned, partialRG1Owned, allDemoted := shutdownWithdrawTestFixtures19109()

	t.Run("clean peered standby runs 0 batches", func(t *testing.T) {
		confPath := filepath.Join(t.TempDir(), "frr.conf")
		exec := &RecordingExecutor{}
		m := NewForTest(confPath, exec)
		if err := m.ApplyFull(allDemoted); err != nil {
			t.Fatalf("ApplyFull(allDemoted): %v", err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		m.StopWithGracefulWithdraw(ctx, &GracefulShutdownWithdrawInput{
			AllOwned:       allOwned,
			PreResignOwned: allDemoted,
			AllDemoted:     allDemoted,
		})
		if got := exec.ShutdownBatchesSnapshot(); len(got) != 0 {
			t.Fatalf("clean standby emitted %d withdrawal batches (%q), want 0", len(got), got)
		}
	})

	t.Run("partial RG owner withdraws only owned RG items", func(t *testing.T) {
		confPath := filepath.Join(t.TempDir(), "frr.conf")
		exec := &RecordingExecutor{}
		m := NewForTest(confPath, exec)
		if err := m.ApplyFull(partialRG1Owned); err != nil {
			t.Fatalf("ApplyFull(partialRG1Owned): %v", err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		m.StopWithGracefulWithdraw(ctx, &GracefulShutdownWithdrawInput{
			AllOwned:       allOwned,
			PreResignOwned: partialRG1Owned,
			AllDemoted:     allDemoted,
		})
		want := [][]string{
			{"router bgp 65000", "no neighbor 172.16.50.2", "exit"},
			{"no ip route 198.51.100.64/26 172.16.50.1 ge-0-0-2.50 5"},
		}
		if got := exec.ShutdownBatchesSnapshot(); !reflect.DeepEqual(got, want) {
			t.Fatalf("partial RG owner batches = %q, want %q", got, want)
		}
	})

	t.Run("degraded standby isolates section batch errors", func(t *testing.T) {
		confPath := filepath.Join(t.TempDir(), "frr.conf")
		failedFirst := false
		exec := &RecordingExecutor{
			ShutdownBatchErrFn: func(lines []string) error {
				if !failedFirst {
					failedFirst = true
					return errors.New("simulated CMD_WARNING_CONFIG_FAILED on absent line")
				}
				return nil
			},
		}
		m := NewForTest(confPath, exec)
		if err := m.ApplyFull(allDemoted); err != nil {
			t.Fatalf("ApplyFull(allDemoted): %v", err)
		}
		m.degraded.Store(true)
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		m.StopWithGracefulWithdraw(ctx, &GracefulShutdownWithdrawInput{
			AllOwned:       allOwned,
			PreResignOwned: allDemoted,
			AllDemoted:     allDemoted,
		})
		got := exec.ShutdownBatchesSnapshot()
		// All 4 sections (BGP, isolated per-interface/protocol IGP batches per
		// #20115, RIP, IFNAME statics) must execute in order even when section 1
		// returned a vtysh error.
		if len(got) < 5 {
			t.Fatalf("degraded standby section isolation ran %d batches (%q), want BGP + isolated IGP + RIP + statics", len(got), got)
		}
		if !strings.HasPrefix(got[0][0], "router bgp ") {
			t.Errorf("batch 0 = %q, want BGP section first", got[0])
		}
		igpEnd := 1
		for igpEnd < len(got) && strings.HasPrefix(got[igpEnd][0], "interface ") {
			igpEnd++
		}
		if igpEnd == 1 {
			t.Fatalf("expected isolated interface-mode IGP batches after BGP, got %q", got)
		}
		if igpEnd+2 != len(got) {
			t.Fatalf("unexpected trailing batch count after %d IGP batches: total=%d (%q)", igpEnd-1, len(got), got)
		}
		if !strings.HasPrefix(got[igpEnd][0], "router rip") {
			t.Errorf("batch %d = %q, want RIP section after IGP", igpEnd, got[igpEnd])
		}
		if !strings.HasPrefix(got[igpEnd+1][0], "no ip") {
			t.Errorf("batch %d = %q, want IFNAME static section last", igpEnd+1, got[igpEnd+1])
		}
	})
}

// TestGracefulShutdownWithdrawDegradedIGPIsolation20115 verifies that in
// degraded or forceAll mode, each interface/protocol IGP withdrawal runs in its
// own vtysh batch so a CMD_WARNING_CONFIG_FAILED on an absent lexicographically
// earlier interface (or sibling protocol on the same interface) never aborts
// withdrawal of later live OSPF/OSPFv3/IS-IS adjacencies (#20115).
func TestGracefulShutdownWithdrawDegradedIGPIsolation20115(t *testing.T) {
	allOwned, _, allDemoted := shutdownWithdrawTestFixtures19109()

	for _, tc := range []struct {
		name     string
		degraded bool
		removeCf bool
	}{
		{name: "degraded flag isolates IGP batches", degraded: true},
		{name: "unreadable frr.conf forceAll isolates IGP batches", removeCf: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			confPath := filepath.Join(t.TempDir(), "frr.conf")
			exec := &RecordingExecutor{
				ShutdownBatchErrFn: func(lines []string) error {
					// Simulate FRR vtysh fail-stop when ge-0-0-1's OSPF area is absent.
					joined := strings.Join(lines, "\n")
					if strings.Contains(joined, "interface ge-0-0-1") && strings.Contains(joined, "no ip ospf area") {
						return errors.New("CMD_WARNING_CONFIG_FAILED: ge-0-0-1 ospf area absent")
					}
					return nil
				},
			}
			m := NewForTest(confPath, exec)
			if err := m.ApplyFull(allDemoted); err != nil {
				t.Fatalf("ApplyFull: %v", err)
			}
			if tc.degraded {
				m.degraded.Store(true)
			}
			if tc.removeCf {
				if err := os.Remove(confPath); err != nil {
					t.Fatalf("remove frr.conf: %v", err)
				}
				// Replace with a directory so readFRRConfNoFollow19532 fails
				// with a real non-ENOENT read error (even under root) and sets
				// forceAll=true.
				if err := os.Mkdir(confPath, 0o700); err != nil {
					t.Fatalf("mkdir frr.conf: %v", err)
				}
			}

			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			m.StopWithGracefulWithdraw(ctx, &GracefulShutdownWithdrawInput{
				AllOwned:       allOwned,
				PreResignOwned: allDemoted,
				AllDemoted:     allDemoted,
			})

			batches := exec.ShutdownBatchesSnapshot()
			// Verify every IGP batch targets exactly one interface and that
			// later live interfaces AND sibling OSPFv3 on ge-0-0-1 executed in
			// separate batches after the failing ge-0-0-1 OSPF batch.
			var sawLiveOSPF2, sawLiveOSPF4, sawSiblingOSPFv3, sawLiveISIS bool
			for _, b := range batches {
				if len(b) == 0 || !strings.HasPrefix(b[0], "interface ") {
					continue
				}
				ifaceCount := 0
				for _, line := range b {
					if strings.HasPrefix(line, "interface ") {
						ifaceCount++
					}
				}
				if ifaceCount != 1 {
					t.Fatalf("degraded IGP batch combined %d interfaces (%q); an absent early interface would abort later ones (#20115)", ifaceCount, b)
				}
				joined := strings.Join(b, "\n")
				if strings.Contains(joined, "interface ge-0-0-1\nno ipv6 ospf6 area 0.0.0.0") {
					sawSiblingOSPFv3 = true
				}
				if strings.Contains(joined, "interface ge-0-0-2.50\nno ip ospf area 0.0.0.0") {
					sawLiveOSPF2 = true
				}
				if strings.Contains(joined, "interface ge-0-0-4\nno ip ospf area 0.0.0.1") {
					sawLiveOSPF4 = true
				}
				if strings.Contains(joined, "interface lo0\nno ip router isis xpf") {
					sawLiveISIS = true
				}
			}
			if !sawSiblingOSPFv3 || !sawLiveOSPF2 || !sawLiveOSPF4 || !sawLiveISIS {
				t.Fatalf("missing isolated live IGP withdrawals after ge-0-0-1 OSPF error: siblingV3=%v ospf2=%v ospf4=%v isis=%v batches=%q",
					sawSiblingOSPFv3, sawLiveOSPF2, sawLiveOSPF4, sawLiveISIS, batches)
			}
		})
	}
}

// TestGracefulShutdownWithdrawCooperatesWithOwedNHT19109 pins that an owed
// #19083 static-NHT rebind and the #19109/#19122 withdrawal batches both
// execute cleanly as separate VtyshConfigLines calls within ctx's budget,
// including when rem < 100ms (true rem/2 split never starves owed NHT).
func TestGracefulShutdownWithdrawCooperatesWithOwedNHT19109(t *testing.T) {
	allOwned, _, allDemoted := shutdownWithdrawTestFixtures19109()

	t.Run("both run separately on healthy vtysh", func(t *testing.T) {
		confPath := filepath.Join(t.TempDir(), "frr.conf")
		exec := &RecordingExecutor{}
		m := NewForTest(confPath, exec)
		if err := m.ApplyFull(allOwned); err != nil {
			t.Fatalf("ApplyFull: %v", err)
		}
		m.nhtRebindMu.Lock()
		m.nhtRebindOwed = true
		m.nhtRebindMu.Unlock()

		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		m.StopWithGracefulWithdraw(ctx, &GracefulShutdownWithdrawInput{
			AllOwned:       allOwned,
			PreResignOwned: allOwned,
			AllDemoted:     allDemoted,
		})
		if got := exec.ShutdownBatchesSnapshot(); len(got) != 4 {
			t.Fatalf("ShutdownBatches = %d, want 4", len(got))
		}
		if got := exec.ConfigBatchesSnapshot(); len(got) != 1 {
			t.Fatalf("NHT ConfigBatches = %d, want 1", len(got))
		}
	})

	for _, budget := range []time.Duration{300 * time.Millisecond, 80 * time.Millisecond} {
		t.Run("hung withdrawal splits "+budget.String()+" cleanly for owed NHT", func(t *testing.T) {
			confPath := filepath.Join(t.TempDir(), "frr.conf")
			exec := &RecordingExecutor{
				ShutdownBatchGate: make(chan struct{}),
			}
			m := NewForTest(confPath, exec)
			if err := m.ApplyFull(allOwned); err != nil {
				t.Fatalf("ApplyFull: %v", err)
			}
			m.nhtRebindMu.Lock()
			m.nhtRebindOwed = true
			m.nhtRebindMu.Unlock()

			ctx, cancel := context.WithTimeout(context.Background(), budget)
			defer cancel()
			start := time.Now()
			m.StopWithGracefulWithdraw(ctx, &GracefulShutdownWithdrawInput{
				AllOwned:       allOwned,
				PreResignOwned: allOwned,
				AllDemoted:     allDemoted,
			})
			if elapsed := time.Since(start); elapsed > time.Second {
				t.Fatalf("StopWithGracefulWithdraw took %v for budget %v", elapsed, budget)
			}
			if got := exec.ShutdownBatchesSnapshot(); len(got) != 1 {
				t.Fatalf("hung first withdrawal batch should stop remaining sections on deadline: ShutdownBatches = %d, want 1", len(got))
			}
			if got := exec.ConfigBatchesSnapshot(); len(got) != 1 {
				t.Fatalf("owed NHT rebind was starved at budget %v: ConfigBatches = %d, want 1", budget, len(got))
			}
		})
	}
}

// TestGracefulShutdownWithdrawContendedReloadMuRespectsDeadline19109 pins that
// StopWithGracefulWithdraw never blocks past ctx's deadline when m.reloadMu is
// held by another writer.
func TestGracefulShutdownWithdrawContendedReloadMuRespectsDeadline19109(t *testing.T) {
	allOwned, _, allDemoted := shutdownWithdrawTestFixtures19109()
	confPath := filepath.Join(t.TempDir(), "frr.conf")
	exec := &RecordingExecutor{}
	m := NewForTest(confPath, exec)
	if err := m.ApplyFull(allOwned); err != nil {
		t.Fatalf("ApplyFull: %v", err)
	}

	m.reloadMu.Lock()
	defer m.reloadMu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer cancel()
	start := time.Now()
	m.StopWithGracefulWithdraw(ctx, &GracefulShutdownWithdrawInput{
		AllOwned:       allOwned,
		PreResignOwned: allOwned,
		AllDemoted:     allDemoted,
	})
	elapsed := time.Since(start)
	if elapsed < 50*time.Millisecond || elapsed > 500*time.Millisecond {
		t.Fatalf("contended reloadMu StopWithGracefulWithdraw elapsed = %v, want bounded near 80ms", elapsed)
	}
	if got := exec.ShutdownBatchesSnapshot(); len(got) != 0 {
		t.Fatalf("contended reloadMu ran %d batches, want 0", len(got))
	}
}

// TestGracefulShutdownWithdrawRestartRecovery19109 verifies that after a
// graceful withdrawal (including when batches error), frr.conf still carries
// the full config without `neighbor shutdown` and a restarted Manager converges
// cleanly under both frr-reload.py and the additive vtysh -f degraded path.
func TestGracefulShutdownWithdrawRestartRecovery19109(t *testing.T) {
	allOwned, _, allDemoted := shutdownWithdrawTestFixtures19109()
	confPath := filepath.Join(t.TempDir(), "frr.conf")

	exec1 := &RecordingExecutor{
		ShutdownBatchErr: errors.New("simulated vtysh transient failure"),
	}
	m1 := NewForTest(confPath, exec1)
	if err := m1.ApplyFull(allOwned); err != nil {
		t.Fatalf("m1.ApplyFull: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	m1.StopWithGracefulWithdraw(ctx, &GracefulShutdownWithdrawInput{
		AllOwned:       allOwned,
		PreResignOwned: allOwned,
		AllDemoted:     allDemoted,
	})
	batches := exec1.ShutdownBatchesSnapshot()
	if len(batches) != 4 {
		t.Fatalf("m1 ShutdownBatches = %d, want 4 (all sections attempted despite errors)", len(batches))
	}
	for _, b := range batches {
		for _, line := range b {
			if strings.Contains(line, "shutdown") {
				t.Fatalf("withdrawal emitted %q; `neighbor shutdown` would block additive vtysh -f restart recovery", line)
			}
		}
	}

	// Restart recovery 1: normal frr-reload.py convergence.
	exec2 := &RecordingExecutor{}
	m2 := NewForTest(confPath, exec2)
	t.Cleanup(m2.Stop)
	if err := m2.ApplyFull(allOwned); err != nil {
		t.Fatalf("restarted m2.ApplyFull (normal reload): %v", err)
	}
	if exec2.ReloadCalls == 0 {
		t.Fatal("restarted m2 did not run frr-reload.py")
	}

	// Restart recovery 2: additive vtysh -f fallback (ErrFRRReloadDegraded)
	// still re-adds every BGP neighbor/IGP/static cleanly without `shutdown`.
	exec3 := &RecordingExecutor{ReloadErr: errors.New("frr-reload.py unavailable")}
	m3 := NewForTest(confPath, exec3)
	t.Cleanup(m3.Stop)
	if err := m3.ApplyFull(allOwned); !errors.Is(err, ErrFRRReloadDegraded) {
		t.Fatalf("restarted m3.ApplyFull (additive fallback) = %v, want ErrFRRReloadDegraded", err)
	}
	afterConf, err := os.ReadFile(confPath)
	if err != nil {
		t.Fatalf("read frr.conf after restart: %v", err)
	}
	if !strings.Contains(string(afterConf), "neighbor 203.0.113.2 remote-as 65002") {
		t.Errorf("frr.conf after restart missing RG0 BGP neighbor:\n%s", afterConf)
	}
	if strings.Contains(string(afterConf), "neighbor 203.0.113.2 shutdown") {
		t.Errorf("frr.conf unexpectedly contains neighbor shutdown:\n%s", afterConf)
	}
}
