package daemon

import (
	"net/netip"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dhcp"
)

// TestClusterRAFailoverDeprecatesPredecessorPDPrefix20144 pins that when RG1
// fails over from node0 (holding P0) to node1 (holding distinct P1) on a shared
// RETH LAN, node1 advertises P1 normally AND advertises P0 with
// PreferredLifetime=0 and bounded ValidLifetime (<= 7200s) without emitting a
// RouterLifetime=0 goodbye. Also verifies a shared delegation (same prefix on
// both nodes) is NOT deprecated and that P0 disappears after its deprecation
// window expires.
func TestClusterRAFailoverDeprecatesPredecessorPDPrefix20144(t *testing.T) {
	baseNow := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	curNow := baseNow
	oldTimeNow := timeNowForRA
	timeNowForRA = func() time.Time { return curNow }
	t.Cleanup(func() { timeNowForRA = oldTimeNow })
	t.Cleanup(dhcp.SetClockForTesting(func() time.Time { return curNow }))

	storeNode0 := testStoreWithSetConfig(t, []string{
		"set chassis cluster cluster-id 1 node 0",
		"set chassis cluster authentication-key aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"set chassis cluster no-private-rg-election",
		"set chassis cluster reth-count 2",
		"set chassis cluster redundancy-group 1 node 0 priority 200",
		"set chassis cluster redundancy-group 1 node 1 priority 100",
		"set interfaces ge-0/0/1 gigether-options redundant-parent reth1",
		"set interfaces reth1 redundant-ether-options redundancy-group 1",
		"set interfaces reth1 unit 0 family inet6",
		"set interfaces ge-0/0/0 unit 0 family inet6 dhcpv6-client client-type stateful",
		"set interfaces ge-0/0/0 unit 0 family inet6 dhcpv6-client update-router-advertisement interface reth1.0",
	})
	storeNode1 := testStoreWithSetConfig(t, []string{
		"set chassis cluster cluster-id 1 node 1",
		"set chassis cluster authentication-key aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"set chassis cluster no-private-rg-election",
		"set chassis cluster reth-count 2",
		"set chassis cluster redundancy-group 1 node 0 priority 200",
		"set chassis cluster redundancy-group 1 node 1 priority 100",
		"set interfaces ge-7/0/1 gigether-options redundant-parent reth1",
		"set interfaces reth1 redundant-ether-options redundancy-group 1",
		"set interfaces reth1 unit 0 family inet6",
		"set interfaces ge-7/0/0 unit 0 family inet6 dhcpv6-client client-type stateful",
		"set interfaces ge-7/0/0 unit 0 family inet6 dhcpv6-client update-router-advertisement interface reth1.0",
	})

	mgr0 := dhcp.NewManagerForTesting(nil)
	mgr0.SetDHCPv6Options("ge-0-0-0", &dhcp.DHCPv6Options{IATypes: []string{"ia-pd"}, PDSubLen: 64, RAIface: "reth1.0"})
	mgr0.SeedDelegatedPrefixesForRATesting("ge-0-0-0", "reth1.0", []dhcp.DelegatedPrefix{
		{
			Interface:         "ge-0-0-0",
			Prefix:            netip.MustParsePrefix("2600:1234:1000::/56"),
			PreferredLifetime: 1800 * time.Second,
			ValidLifetime:     3600 * time.Second,
			Obtained:          baseNow,
		},
	})
	d0 := &Daemon{
		store:    storeNode0,
		dhcp:     mgr0,
		rgStates: make(map[int]*rgStateMachine),
	}
	d0.getOrCreateRGState(1).SetVRRP("reth1", true)

	// Node0 (initial primary) exports its active RG-owned PD PIOs for handoff.
	entries := d0.buildActiveRGPDPIOEntries(storeNode0.ActiveConfig(), baseNow)
	if len(entries) != 1 || entries[0].RAIface != "reth1.0" || entries[0].Prefix.String() != "2600:1234:1000::/64" {
		t.Fatalf("node0 active RG PD PIO entries = %+v, want [reth1.0 2600:1234:1000::/64]", entries)
	}

	// Node1 receives node0's PD PIO snapshot over SessionSync before failover.
	ss1 := cluster.NewSessionSync(":0", "10.0.0.1:4785", nil)
	ss1.RecordPeerPDPIOs(entries, baseNow)

	mgr1 := dhcp.NewManagerForTesting(nil)
	mgr1.SetDHCPv6Options("ge-7-0-0", &dhcp.DHCPv6Options{IATypes: []string{"ia-pd"}, PDSubLen: 64, RAIface: "reth1.0"})
	mgr1.SeedDelegatedPrefixesForRATesting("ge-7-0-0", "reth1.0", []dhcp.DelegatedPrefix{
		{
			Interface:         "ge-7-0-0",
			Prefix:            netip.MustParsePrefix("2600:1234:2000::/56"),
			PreferredLifetime: 1800 * time.Second,
			ValidLifetime:     3600 * time.Second,
			Obtained:          baseNow,
		},
	})
	d1 := &Daemon{
		store:       storeNode1,
		dhcp:        mgr1,
		rgStates:    make(map[int]*rgStateMachine),
		sessionSync: ss1,
	}

	// Failover: node1 becomes primary for RG1.
	d1.getOrCreateRGState(1).SetVRRP("reth1", true)
	desired, _ := d1.clusterRAConfigSets(storeNode1.ActiveConfig())
	if len(desired) != 1 {
		t.Fatalf("node1 desired RA count = %d, want 1", len(desired))
	}
	raCfg := desired[0]
	if raCfg.DefaultLifetimeSet && raCfg.DefaultLifetime == 0 {
		t.Fatal("failover RA must not set DefaultLifetime=0 (would withdraw shared default router)")
	}
	var p0, p1 *config.RAPrefix
	for _, p := range raCfg.Prefixes {
		switch p.Prefix {
		case "2600:1234:1000::/64":
			p0 = p
		case "2600:1234:2000::/64":
			p1 = p
		}
	}
	if p1 == nil || p1.PreferredLife <= 0 {
		t.Fatalf("new primary prefix P1 missing or deprecated: %+v", p1)
	}
	if p0 == nil {
		t.Fatalf("predecessor prefix P0 missing from failover RA prefixes: %+v", raCfg.Prefixes)
	}
	if !p0.PreferredLifeSet || p0.PreferredLife != 0 {
		t.Fatalf("predecessor prefix P0 must be deprecated (PreferredLife=0, PreferredLifeSet=true), got %+v", p0)
	}
	if p0.ValidLifetime <= 0 || p0.ValidLifetime > 7200 {
		t.Fatalf("predecessor prefix P0 valid lifetime = %d, want (0, 7200]", p0.ValidLifetime)
	}

	// Stability across 2s ticks: RA digest must not flap while P0 is in window.
	hash1 := raDesiredHash(desired)
	curNow = baseNow.Add(2 * time.Second)
	desired2, _ := d1.clusterRAConfigSets(storeNode1.ActiveConfig())
	if hash2 := raDesiredHash(desired2); hash1 != hash2 {
		t.Fatalf("RA desired hash flapped across 2s tick: %q vs %q", hash1, hash2)
	}

	// Shared delegation guard: if node1 also actively holds P0 (fresh node
	// holding the same delegated prefix as node0), P0 is NOT deprecated or duplicated.
	mgr1Shared := dhcp.NewManagerForTesting(nil)
	mgr1Shared.SetDHCPv6Options("ge-7-0-0", &dhcp.DHCPv6Options{IATypes: []string{"ia-pd"}, PDSubLen: 64, RAIface: "reth1.0"})
	mgr1Shared.SeedDelegatedPrefixesForRATesting("ge-7-0-0", "reth1.0", []dhcp.DelegatedPrefix{
		{
			Interface:         "ge-7-0-0",
			Prefix:            netip.MustParsePrefix("2600:1234:1000::/56"),
			PreferredLifetime: 1800 * time.Second,
			ValidLifetime:     3600 * time.Second,
			Obtained:          baseNow,
		},
	})
	d1Shared := &Daemon{
		store:       storeNode1,
		dhcp:        mgr1Shared,
		rgStates:    make(map[int]*rgStateMachine),
		sessionSync: ss1,
	}
	d1Shared.getOrCreateRGState(1).SetVRRP("reth1", true)
	sharedDesired, _ := d1Shared.clusterRAConfigSets(storeNode1.ActiveConfig())
	if len(sharedDesired) != 1 || len(sharedDesired[0].Prefixes) != 1 ||
		sharedDesired[0].Prefixes[0].Prefix != "2600:1234:1000::/64" ||
		sharedDesired[0].Prefixes[0].PreferredLife <= 0 {
		t.Fatalf("shared delegation P0 must stay preferred and not duplicated/deprecated, got %+v", sharedDesired[0].Prefixes)
	}

	// Expiry: after P0's valid window expires, P0 disappears cleanly while P1 remains active.
	mgr1.SeedDelegatedPrefixesForRATesting("ge-7-0-0", "reth1.0", []dhcp.DelegatedPrefix{
		{
			Interface:         "ge-7-0-0",
			Prefix:            netip.MustParsePrefix("2600:1234:2000::/56"),
			PreferredLifetime: 1800 * time.Second,
			ValidLifetime:     7200 * time.Second,
			Obtained:          baseNow,
		},
	})
	curNow = baseNow.Add(3601 * time.Second)
	afterExpiry, _ := d1.clusterRAConfigSets(storeNode1.ActiveConfig())
	if len(afterExpiry) != 1 || len(afterExpiry[0].Prefixes) != 1 || afterExpiry[0].Prefixes[0].Prefix != "2600:1234:2000::/64" {
		t.Fatalf("expired P0 was not pruned from RA prefixes: %+v", afterExpiry[0].Prefixes)
	}
}
