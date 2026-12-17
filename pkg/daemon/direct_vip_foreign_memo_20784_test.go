package daemon

import (
	"fmt"
	"net/netip"
	"testing"

	"github.com/vishvananda/netlink"

	"github.com/psaab/xpf/pkg/vipstamp"
)

func TestDirectVIPReconcileMemoizesForeignLinkByIndexPerDump20784(t *testing.T) {
	lines := []string{
		"set chassis cluster cluster-id 1",
		"set chassis cluster authentication-key test-cluster-psk-20784",
		"set chassis cluster node 0",
		"set chassis cluster control-interface em0",
		"set chassis cluster peer-address 10.99.0.2",
		"set interfaces em0 unit 0 family inet address 10.99.0.1/24",
		"set chassis cluster reth-count 4",
	}
	for rg := 1; rg <= 4; rg++ {
		reth := fmt.Sprintf("reth%d", rg-1)
		phys := fmt.Sprintf("ge-0/0/%d", rg)
		lines = append(lines,
			fmt.Sprintf("set chassis cluster redundancy-group %d node 0 priority 200", rg),
			fmt.Sprintf("set interfaces %s redundant-ether-options redundancy-group %d", reth, rg),
			fmt.Sprintf("set interfaces %s gigether-options redundant-parent %s", phys, reth),
		)
		for v := 1; v <= 16; v++ {
			lines = append(lines,
				fmt.Sprintf("set interfaces %s unit 0 family inet address 10.%d.0.%d/24", reth, rg, v),
			)
		}
	}
	store := testStoreWithSetConfig(t, lines)

	k := &fakeKernel18573{
		t: t,
		links: map[string]int{
			"ge-0-0-1": 10,
			"ge-0-0-2": 11,
			"ge-0-0-3": 12,
			"ge-0-0-4": 13,
			"eth99":    99,
		},
	}
	// Seed 16 stamped addresses on each of the 4 RETH member devices + 2 truly
	// unconfigured stamped leftovers on foreign eth99 (index 99).
	for rg := 1; rg <= 4; rg++ {
		netdev := fmt.Sprintf("ge-0-0-%d", rg)
		for v := 1; v <= 16; v++ {
			k.put(netdev, fmt.Sprintf("10.%d.0.%d/24", rg, v), vipstamp.Proto)
		}
	}
	k.put("eth99", "192.0.2.1/24", vipstamp.Proto)
	k.put("eth99", "192.0.2.2/24", vipstamp.Proto)

	d := &Daemon{store: store}
	k.install(t, d)

	// Wrap directVIPLinkByIndexFn to count per-dump foreign lookups.
	origIdxFn := directVIPLinkByIndexFn
	lookupCounts := make(map[int]int)
	directVIPLinkByIndexFn = func(idx int) (netlink.Link, error) {
		lookupCounts[idx]++
		return origIdxFn(idx)
	}

	// Reconcile all 4 groups in one pass.
	for rg := 1; rg <= 4; rg++ {
		clear(lookupCounts)
		d.reconcileDirectVIPAddrs(rg, true)

		// Each foreign device (the other 3 RETHs plus eth99 while it still has
		// rows) MUST be looked up at most ONCE per dump — never 16 times.
		for idx, count := range lookupCounts {
			if count > 1 {
				t.Fatalf("rg=%d: foreign link index %d resolved %d times in one dump, want <= 1", rg, idx, count)
			}
		}
		if len(lookupCounts) > 4 {
			t.Fatalf("rg=%d: looked up %d distinct foreign indices, want <= 4", rg, len(lookupCounts))
		}
	}

	// Verify all 64 configured VIPs across all 4 groups were preserved while the
	// 2 unconfigured stamped leftovers on eth99 were removed.
	for rg := 1; rg <= 4; rg++ {
		netdev := fmt.Sprintf("ge-0-0-%d", rg)
		for v := 1; v <= 16; v++ {
			addr := fmt.Sprintf("10.%d.0.%d/24", rg, v)
			if present, _ := k.has(netdev, addr); !present {
				t.Fatalf("configured VIP %s on %s was unexpectedly removed", addr, netdev)
			}
		}
	}
	for _, orphan := range []string{"192.0.2.1/24", "192.0.2.2/24"} {
		if present, _ := k.has("eth99", orphan); present {
			t.Fatalf("unconfigured stamped leftover %s on eth99 was not removed", orphan)
		}
	}

	// Verify failed lookups are NOT cached as empty strings across dumps (still
	// retried safely when link becomes resolvable later).
	k.put("eth99", "192.0.2.9/24", vipstamp.Proto)
	failIdx := true
	directVIPLinkByIndexFn = func(idx int) (netlink.Link, error) {
		if idx == 99 && failIdx {
			return nil, netlink.LinkNotFoundError{}
		}
		return origIdxFn(idx)
	}
	d.reconcileDirectVIPAddrs(1, true)
	if k.find(99, netip.MustParsePrefix("192.0.2.9/24")) < 0 {
		t.Fatal("unresolved foreign stamped row must not be deleted when LinkByIndex fails")
	}
	failIdx = false
	d.reconcileDirectVIPAddrs(1, true)
	if k.find(99, netip.MustParsePrefix("192.0.2.9/24")) >= 0 {
		t.Fatal("foreign stamped leftover must be deleted once LinkByIndex recovers")
	}
}
