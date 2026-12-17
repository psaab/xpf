package daemon

import (
	"context"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dhcp"
)

func TestPeerPDPIOLongLivedDelegationRefreshesBeforeStandbyExpiry20612(t *testing.T) {
	baseNow := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	var clockMu sync.Mutex
	curNow := baseNow
	getNow := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curNow
	}
	setNow := func(ts time.Time) {
		clockMu.Lock()
		curNow = ts
		clockMu.Unlock()
	}

	oldTimeNow := timeNowForRA
	timeNowForRA = getNow
	t.Cleanup(func() { timeNowForRA = oldTimeNow })
	t.Cleanup(dhcp.SetClockForTesting(getNow))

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

	// Real connected SessionSync pair so QueuePDPIOSnapshot sends over the wire
	// without reconnect.
	addr0 := freeTCPAddr18648(t)
	addr1 := freeTCPAddr18648(t)
	if netip.MustParseAddrPort(addr1).Port() > netip.MustParseAddrPort(addr0).Port() {
		addr0, addr1 = addr1, addr0
	}
	ss0 := cluster.NewSessionSync(addr0, addr1, nil)
	ss1 := cluster.NewSessionSync(addr1, addr0, nil)
	ss0.SetLocalSnapshotProtocolVersion(1)
	ss1.SetLocalSnapshotProtocolVersion(1)

	var recvMu sync.Mutex
	var recvCount int
	ss1.OnPeerPDPIOReceived = func(entries []cluster.PeerPDPIOEntry) {
		// Mirror receipt onto standby at the injected logical clock so we can
		// simulate a 3-hour stable connection deterministically.
		ss1.RecordPeerPDPIOs(entries, getNow())
		recvMu.Lock()
		recvCount++
		recvMu.Unlock()
	}

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() {
		cancel()
		ss1.Stop()
		ss0.Stop()
	})
	if err := ss0.Start(ctx); err != nil {
		t.Fatalf("ss0.Start: %v", err)
	}
	if err := ss1.Start(ctx); err != nil {
		t.Fatalf("ss1.Start: %v", err)
	}
	waitCond20010(t, 5*time.Second, "SessionSync connection", func() bool {
		return ss0.IsConnected() && ss1.IsConnected()
	})

	// 8-hour delegation on node0: ValidRemaining stays capped at 7200s for 6h.
	mgr0 := dhcp.NewManagerForTesting(nil)
	mgr0.SetDHCPv6Options("ge-0-0-0", &dhcp.DHCPv6Options{IATypes: []string{"ia-pd"}, PDSubLen: 64, RAIface: "reth1.0"})
	mgr0.SeedDelegatedPrefixesForRATesting("ge-0-0-0", "reth1.0", []dhcp.DelegatedPrefix{
		{
			Interface:         "ge-0-0-0",
			Prefix:            netip.MustParsePrefix("2600:1234:1000::/56"),
			PreferredLifetime: 4 * time.Hour,
			ValidLifetime:     8 * time.Hour,
			Obtained:          baseNow,
		},
	})
	d0 := &Daemon{
		store:       storeNode0,
		dhcp:        mgr0,
		rgStates:    make(map[int]*rgStateMachine),
		sessionSync: ss0,
	}
	d0.getOrCreateRGState(1).SetVRRP("reth1", true)

	// Publish at t=0h -> standby receives publication #1.
	d0.publishActiveRGPDPIOs(storeNode0.ActiveConfig())
	waitCond20010(t, 3*time.Second, "initial PD PIO delivery", func() bool {
		recvMu.Lock()
		defer recvMu.Unlock()
		return recvCount == 1
	})

	// Advance 30 minutes (below refresh interval): unchanged digest must stay deduplicated.
	setNow(baseNow.Add(30 * time.Minute))
	d0.publishActiveRGPDPIOs(storeNode0.ActiveConfig())
	time.Sleep(50 * time.Millisecond)
	recvMu.Lock()
	after30m := recvCount
	recvMu.Unlock()
	if after30m != 1 {
		t.Fatalf("expected dedup within refresh window at 30m, got %d deliveries", after30m)
	}

	// Advance to 1h, 2h, 3h across a stable unchanged 8h delegation: primary must
	// republish periodically before the 7200s standby expiry.
	wantCount := 1
	for _, h := range []time.Duration{time.Hour, 2 * time.Hour, 3 * time.Hour} {
		setNow(baseNow.Add(h))
		d0.publishActiveRGPDPIOs(storeNode0.ActiveConfig())
		wantCount++
		waitCond20010(t, 3*time.Second, "periodic PD PIO refresh", func() bool {
			recvMu.Lock()
			defer recvMu.Unlock()
			return recvCount >= wantCount
		})
	}

	// Failover at hour 3: node1 becomes primary with a distinct prefix and MUST
	// emit node0's predecessor PIO with PreferredLifetime=0.
	mgr1 := dhcp.NewManagerForTesting(nil)
	mgr1.SetDHCPv6Options("ge-7-0-0", &dhcp.DHCPv6Options{IATypes: []string{"ia-pd"}, PDSubLen: 64, RAIface: "reth1.0"})
	mgr1.SeedDelegatedPrefixesForRATesting("ge-7-0-0", "reth1.0", []dhcp.DelegatedPrefix{
		{
			Interface:         "ge-7-0-0",
			Prefix:            netip.MustParsePrefix("2600:1234:2000::/56"),
			PreferredLifetime: 4 * time.Hour,
			ValidLifetime:     8 * time.Hour,
			Obtained:          baseNow,
		},
	})
	d1 := &Daemon{
		store:       storeNode1,
		dhcp:        mgr1,
		rgStates:    make(map[int]*rgStateMachine),
		sessionSync: ss1,
	}
	d1.getOrCreateRGState(1).SetVRRP("reth1", true)

	desired, _ := d1.clusterRAConfigSets(storeNode1.ActiveConfig())
	if len(desired) != 1 {
		t.Fatalf("node1 desired RA count at hour 3 = %d, want 1", len(desired))
	}
	var p0, p1 *config.RAPrefix
	for _, p := range desired[0].Prefixes {
		switch p.Prefix {
		case "2600:1234:1000::/64":
			p0 = p
		case "2600:1234:2000::/64":
			p1 = p
		}
	}
	if p1 == nil || p1.PreferredLife <= 0 {
		t.Fatalf("node1 missing active prefix P1 at hour 3: %+v", p1)
	}
	if p0 == nil || !p0.PreferredLifeSet || p0.PreferredLife != 0 || p0.ValidLifetime <= 0 {
		t.Fatalf("node1 lost predecessor deprecation PIO P0 after 3 stable hours: %+v", p0)
	}

	// Control: stop publishing after hour 3; at hour 5 + 1s (> 2h after last
	// publication), standby retention MUST still expire cleanly.
	setNow(baseNow.Add(5*time.Hour + time.Second))
	desiredAfterExpiry, _ := d1.clusterRAConfigSets(storeNode1.ActiveConfig())
	for _, ra := range desiredAfterExpiry {
		for _, p := range ra.Prefixes {
			if p.Prefix == "2600:1234:1000::/64" {
				t.Fatalf("predecessor PIO P0 failed to expire 2h after publication stopped: %+v", p)
			}
		}
	}
}
