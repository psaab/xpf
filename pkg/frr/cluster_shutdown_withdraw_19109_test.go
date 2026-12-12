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

func shutdownWithdrawTestFixtures19109() (allOwned, withoutGlobal, allDemoted *FullConfig) {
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
				{Address: "172.16.50.2", PeerAS: 65001},                // data-RG neighbor (stays in WithoutGlobal)
				{Address: "203.0.113.2", PeerAS: 65002},                // RG0-following neighbor
				{Address: "2001:db8:99::2", PeerAS: 65003},             // RG0-following v6 neighbor
				{Address: "203.0.113.9", PeerAS: 65009, Disable: true}, // disabled (must exclude)
				{Address: "203.0.113.10", PeerAS: 0},                   // remote-as 0 (must exclude)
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

	// WithoutGlobal retains data-RG (reth0.50 / 172.16.50.2) and drops RG0-following items.
	withoutGlobal = &FullConfig{
		ClusterMode:           true,
		RethMap:               rethMap,
		IPv6NextHopInterfaces: v6Infer,
		IfNameResolver:        resolve,
		StaticRoutes:          allOwned.StaticRoutes,
		Inet6StaticRoutes:     allOwned.Inet6StaticRoutes,
		OSPF: &config.OSPFConfig{
			RouterID: "192.0.2.1",
			Areas:    []*config.OSPFArea{{ID: "0.0.0.0", Interfaces: []*config.OSPFInterface{{Name: "reth0.50"}}}},
		},
		OSPFv3: &config.OSPFv3Config{
			RouterID: "192.0.2.1",
			Areas:    []*config.OSPFv3Area{{ID: "0.0.0.0", Interfaces: []*config.OSPFv3Interface{{Name: "reth0.50"}}}},
		},
		ISIS: &config.ISISConfig{
			NET:        "49.0001.0100.0000.0001.00",
			Interfaces: []*config.ISISInterface{{Name: "reth0.50"}},
		},
		BGP: &config.BGPConfig{
			LocalAS: 65000,
			Neighbors: []*config.BGPNeighbor{
				{Address: "172.16.50.2", PeerAS: 65001},
			},
		},
		Instances: []InstanceConfig{
			{
				Name:         "BLUE",
				VRFName:      "vrf-BLUE",
				StaticRoutes: []*config.StaticRoute{vrfOwnedV4GwIf},
			},
			{
				Name:         "FWD",
				TableID:      10,
				StaticRoutes: []*config.StaticRoute{fwdOwnedV4IfOnly},
			},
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
	return allOwned, withoutGlobal, allDemoted
}

// TestGracefulShutdownWithdrawFullBatchAndExclusions19109 pins the exact
// deterministic batch for #19109 + #19122, verifies excluded items never appear,
// and confirms frr.conf, WriteGeneration, UnconditionalWriteGeneration, and
// frr-reload.py remain completely untouched.
func TestGracefulShutdownWithdrawFullBatchAndExclusions19109(t *testing.T) {
	allOwned, withoutGlobal, allDemoted := shutdownWithdrawTestFixtures19109()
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
		AllOwned:             allOwned,
		WithoutGlobal:        withoutGlobal,
		AllDemoted:           allDemoted,
		PreResignGlobalOwned: true,
		PreResignAnyRGOwned:  true,
	})

	batches := exec.ShutdownBatchesSnapshot()
	if len(batches) != 1 {
		t.Fatalf("ShutdownBatches count = %d (%q), want 1", len(batches), batches)
	}
	want := []string{
		// 1. #19122 IFNAME-class owned statics (sorted)
		"no ip route 198.51.100.128/26 ge-0-0-2.50 5",
		"no ip route 198.51.100.64/26 172.16.50.1 ge-0-0-2.50 5",
		"no ip route 198.51.200.0/24 172.16.60.1 ge-0-0-2.50 5 vrf vrf-BLUE",
		"no ip route 198.51.210.0/24 ge-0-0-2.50 5 table 10",
		"no ipv6 route 2001:db8:2::/64 fe80::1 ge-0-0-2.50 5",
		"no ipv6 route 2001:db8:3::/64 ge-0-0-2.50 5",
		// 2. #19109 RG0-following IGP interfaces (sorted, kernel netdev names, every mode closed with exit)
		"interface ge-0-0-1",
		"no ip ospf area 0.0.0.0",
		"no ipv6 ospf6 area 0.0.0.0",
		"exit",
		"interface ge-0-0-4",
		"no ip ospf area 0.0.0.1",
		"exit",
		"interface lo0",
		"no ip router isis xpf",
		"no ipv6 router isis xpf",
		"exit",
		"router rip vrf vrf-BLUE",
		"no network ge-0-0-4",
		"exit",
		// 3. #19109 RG0-following BGP neighbors (never `shutdown`)
		"router bgp 65000",
		"no neighbor 2001:db8:99::2",
		"no neighbor 203.0.113.2",
		"exit",
		"router bgp 65010 vrf vrf-BLUE",
		"no neighbor 192.0.2.5",
		"exit",
	}
	if !reflect.DeepEqual(batches[0], want) {
		t.Fatalf("withdrawal batch mismatch:\n got: %q\nwant: %q", batches[0], want)
	}
	joined := strings.Join(batches[0], "\n")
	for _, forbidden := range []string{
		"shutdown",
		"198.51.100.0/24", // plain v4 NHT-covered
		"2001:db8:1::/64", // global v6 gw+ifname zebra-covered
		"198.51.100.192",  // Null0/discard
		"10.99.0.0/24",    // node-local non-HA static
		"ge-0-0-2.50\n",   // data-RG RETH interface must not be in IGP blocks
		"172.16.50.2",     // data-RG BGP neighbor
		"203.0.113.9",     // disabled neighbor
		"203.0.113.10",    // remote-as 0 neighbor
		"198.18.0.1",      // forwarding-instance BGP
		"ge-0-0-9",        // disabled OSPF interface
	} {
		if strings.Contains(joined, forbidden) {
			t.Errorf("withdrawal batch unexpectedly contained %q:\n%s", forbidden, joined)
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

	// Default-VRF RIP (without same-table IS-IS #17735 conflict) withdraws
	// strictly the RG0-following interface while keeping the data-RG interface.
	ripAll := &FullConfig{
		ClusterMode:    true,
		IfNameResolver: allOwned.IfNameResolver,
		RIP:            &config.RIPConfig{Interfaces: []string{"reth0.50", "ge-0/0/3.0"}},
	}
	ripNoGlobal := &FullConfig{
		ClusterMode:    true,
		IfNameResolver: allOwned.IfNameResolver,
		RIP:            &config.RIPConfig{Interfaces: []string{"reth0.50"}},
	}
	ripExec := &RecordingExecutor{}
	ripMgr := NewForTest(filepath.Join(t.TempDir(), "frr-rip.conf"), ripExec)
	if err := ripMgr.ApplyFull(ripAll); err != nil {
		t.Fatalf("ApplyFull(ripAll): %v", err)
	}
	ripMgr.StopWithGracefulWithdraw(ctx, &GracefulShutdownWithdrawInput{
		AllOwned:             ripAll,
		WithoutGlobal:        ripNoGlobal,
		AllDemoted:           &FullConfig{ClusterMode: true},
		PreResignGlobalOwned: true,
		PreResignAnyRGOwned:  true,
	})
	ripBatches := ripExec.ShutdownBatchesSnapshot()
	wantRIP := []string{"router rip", "no network ge-0-0-3", "exit"}
	if len(ripBatches) != 1 || !reflect.DeepEqual(ripBatches[0], wantRIP) {
		t.Fatalf("default-VRF RIP withdrawal = %q, want [%q]", ripBatches, wantRIP)
	}
}

// TestGracefulShutdownWithdrawCleanVsDegradedStandby19109 verifies that a clean
// peered standby runs zero vtysh withdrawal batches, while a degraded standby
// (whose additive fallback may have left stale FRR config behind) still runs
// the withdrawal batch.
func TestGracefulShutdownWithdrawCleanVsDegradedStandby19109(t *testing.T) {
	allOwned, withoutGlobal, allDemoted := shutdownWithdrawTestFixtures19109()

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
			AllOwned:             allOwned,
			WithoutGlobal:        withoutGlobal,
			AllDemoted:           allDemoted,
			PreResignGlobalOwned: false,
			PreResignAnyRGOwned:  false,
		})
		if got := exec.ShutdownBatchesSnapshot(); len(got) != 0 {
			t.Fatalf("clean standby emitted %d withdrawal batches (%q), want 0", len(got), got)
		}
	})

	t.Run("degraded standby withdraws stale config", func(t *testing.T) {
		confPath := filepath.Join(t.TempDir(), "frr.conf")
		exec := &RecordingExecutor{}
		m := NewForTest(confPath, exec)
		if err := m.ApplyFull(allDemoted); err != nil {
			t.Fatalf("ApplyFull(allDemoted): %v", err)
		}
		// Simulate degraded additive-fallback state on standby.
		m.degraded.Store(true)
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		m.StopWithGracefulWithdraw(ctx, &GracefulShutdownWithdrawInput{
			AllOwned:             allOwned,
			WithoutGlobal:        withoutGlobal,
			AllDemoted:           allDemoted,
			PreResignGlobalOwned: false,
			PreResignAnyRGOwned:  false,
		})
		got := exec.ShutdownBatchesSnapshot()
		if len(got) != 1 || len(got[0]) == 0 {
			t.Fatalf("degraded standby ShutdownBatches = %q, want 1 non-empty withdrawal batch", got)
		}
	})
}

// TestGracefulShutdownWithdrawCooperatesWithOwedNHT19109 pins that an owed
// #19083 static-NHT rebind and the #19109/#19122 withdrawal batch both execute
// as separate VtyshConfigLines batches within ctx's budget (and that a hung
// withdrawal batch splits budget cleanly so the owed NHT rebind still runs).
func TestGracefulShutdownWithdrawCooperatesWithOwedNHT19109(t *testing.T) {
	allOwned, withoutGlobal, allDemoted := shutdownWithdrawTestFixtures19109()

	t.Run("both batches run separately on healthy vtysh", func(t *testing.T) {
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
			AllOwned:             allOwned,
			WithoutGlobal:        withoutGlobal,
			AllDemoted:           allDemoted,
			PreResignGlobalOwned: true,
			PreResignAnyRGOwned:  true,
		})
		if got := exec.ShutdownBatchesSnapshot(); len(got) != 1 {
			t.Fatalf("ShutdownBatches = %d, want 1", len(got))
		}
		if got := exec.ConfigBatchesSnapshot(); len(got) != 1 {
			t.Fatalf("NHT ConfigBatches = %d, want 1", len(got))
		}
	})

	t.Run("hung withdrawal yields remaining split budget to owed NHT", func(t *testing.T) {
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

		// 300ms total -> 150ms split for withdrawal (which times out on gate),
		// leaving ~150ms for the owed NHT rebind to complete cleanly.
		ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		defer cancel()
		start := time.Now()
		m.StopWithGracefulWithdraw(ctx, &GracefulShutdownWithdrawInput{
			AllOwned:             allOwned,
			WithoutGlobal:        withoutGlobal,
			AllDemoted:           allDemoted,
			PreResignGlobalOwned: true,
			PreResignAnyRGOwned:  true,
		})
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Fatalf("StopWithGracefulWithdraw took %v, expected bounded split around 150-300ms", elapsed)
		}
		if got := exec.ShutdownBatchesSnapshot(); len(got) != 1 {
			t.Fatalf("ShutdownBatches = %d, want 1", len(got))
		}
		if got := exec.ConfigBatchesSnapshot(); len(got) != 1 {
			t.Fatalf("owed NHT rebind was starved by hung withdrawal: ConfigBatches = %d, want 1", len(got))
		}
	})
}

// TestGracefulShutdownWithdrawRestartRecovery19109 verifies that after a
// graceful withdrawal (including when the batch errors), frr.conf still carries
// the full config without `neighbor shutdown` and a restarted Manager converges
// cleanly under both frr-reload.py and the additive vtysh -f degraded path.
func TestGracefulShutdownWithdrawRestartRecovery19109(t *testing.T) {
	allOwned, withoutGlobal, allDemoted := shutdownWithdrawTestFixtures19109()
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
		AllOwned:             allOwned,
		WithoutGlobal:        withoutGlobal,
		AllDemoted:           allDemoted,
		PreResignGlobalOwned: true,
		PreResignAnyRGOwned:  true,
	})
	if got := exec1.ShutdownBatchesSnapshot(); len(got) != 1 {
		t.Fatalf("m1 ShutdownBatches = %d, want 1", len(got))
	}
	for _, line := range exec1.ShutdownBatchesSnapshot()[0] {
		if strings.Contains(line, "shutdown") {
			t.Fatalf("withdrawal emitted %q; `neighbor shutdown` would block additive vtysh -f restart recovery", line)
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
