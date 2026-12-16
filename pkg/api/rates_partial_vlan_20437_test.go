package api

import (
	"fmt"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dataplane"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	"github.com/psaab/xpf/pkg/nicstats"
	"github.com/vishvananda/netlink"
)

// TestRateHistoryParentCoveredVLANUnitsDoNotMarkTotalPartial20437 pins #20437:
//  1. A healthy AF_XDP-bound trunk parent with logical VLAN children leaves the
//     children in UnavailableInterfaces (no fabricated child counters) while
//     keeping PartialTotal == false because the parent's counters already
//     include the children's traffic.
//  2. When the bound parent's read fails, PartialTotal flips to true.
//  3. When a VLAN child is sampled without its bound parent row present in
//     rows, PartialTotal stays true because the parent's traffic is omitted.
func TestRateHistoryParentCoveredVLANUnitsDoNotMarkTotalPartial20437(t *testing.T) {
	cfg := &config.Config{
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"ge-0/0/0":    {Name: "ge-0/0/0"},
				"ge-0/0/0.50": {Name: "ge-0/0/0.50"},
				"ge-0/0/0.80": {Name: "ge-0/0/0.80"},
				"fxp0":        {Name: "fxp0"},
			},
		},
	}
	dp := &rateSamplerStubDP19774{
		Manager: dataplane.New(),
		scope: dpuserspace.BindingIfindexScope{
			BoundParents:         map[int]struct{}{10: {}},
			ChildParentByIfindex: map[int]int{11: 10, 12: 10},
		},
		dpRxBytes: map[int]uint64{10: 1000},
	}
	srv := &Server{
		dp:          dp,
		rateHistory: NewRateHistory(),
		nicStatsFn:  func(string) nicstats.HWDrops { return nicstats.HWDrops{} },
	}

	mkLinks := func(fxpRx uint64) []netlink.Link {
		return []netlink.Link{
			&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{
				Index: 10, Name: cfg.ResolveKernelIfName("ge-0/0/0"),
				Statistics: &netlink.LinkStatistics{RxBytes: 10, RxPackets: 1},
			}},
			&netlink.Vlan{LinkAttrs: netlink.LinkAttrs{
				Index: 11, ParentIndex: 10, Name: cfg.ResolveKernelIfName("ge-0/0/0.50"),
				Statistics: &netlink.LinkStatistics{RxBytes: 20, RxPackets: 1},
			}, VlanId: 50},
			&netlink.Vlan{LinkAttrs: netlink.LinkAttrs{
				Index: 12, ParentIndex: 10, Name: cfg.ResolveKernelIfName("ge-0/0/0.80"),
				Statistics: &netlink.LinkStatistics{RxBytes: 30, RxPackets: 1},
			}, VlanId: 80},
			&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{
				Index: 20, Name: cfg.ResolveKernelIfName("fxp0"),
				Statistics: &netlink.LinkStatistics{RxBytes: fxpRx, RxPackets: fxpRx / 100},
			}},
		}
	}

	t0 := time.Unix(1_730_000_080, 0)
	srv.rateHistory.Observe(t0, srv.collectRateRows(cfg, mkLinks(1000)), 5)
	dp.dpRxBytes[10] = 2000
	srv.rateHistory.Observe(t0.Add(1*time.Second), srv.collectRateRows(cfg, mkLinks(1500)), 5)

	resHealthy := srv.rateHistory.Query(10*time.Minute, "")
	if resHealthy.PartialTotal {
		t.Fatalf("healthy trunk+VLAN config marked PartialTotal=true, want false: %+v", resHealthy)
	}
	if got := fmt.Sprint(resHealthy.UnavailableInterfaces); got != "[ge-0/0/0.50 ge-0/0/0.80]" {
		t.Fatalf("UnavailableInterfaces = %s, want [ge-0/0/0.50 ge-0/0/0.80]", got)
	}
	if len(resHealthy.Interfaces["ge-0/0/0.50"]) != 0 || len(resHealthy.Interfaces["ge-0/0/0.80"]) != 0 {
		t.Fatalf("VLAN child rows must stay empty (unavailable): .50=%+v .80=%+v",
			resHealthy.Interfaces["ge-0/0/0.50"], resHealthy.Interfaces["ge-0/0/0.80"])
	}

	// Also verify ParentIndex-only child resolution (empty ChildParentByIfindex)
	// keeps PartialTotal == false when the parent succeeds.
	dp.scope = dpuserspace.BindingIfindexScope{BoundParents: map[int]struct{}{10: {}}}
	dp.dpRxBytes[10] = 3000
	srv.rateHistory.Observe(t0.Add(2*time.Second), srv.collectRateRows(cfg, mkLinks(2000)), 5)
	if srv.rateHistory.Query(10*time.Minute, "").PartialTotal {
		t.Fatal("ParentIndex-only VLAN children with healthy bound parent marked PartialTotal=true, want false")
	}

	// Failing the bound physical parent read MUST flip PartialTotal to true.
	dp.stale = true
	srv.rateHistory.Observe(t0.Add(3*time.Second), srv.collectRateRows(cfg, mkLinks(2500)), 5)
	resStale := srv.rateHistory.Query(10*time.Minute, "")
	if !resStale.PartialTotal {
		t.Fatal("failed bound parent read left PartialTotal=false, want true")
	}
	if got := fmt.Sprint(resStale.UnavailableInterfaces); got != "[ge-0/0/0 ge-0/0/0.50 ge-0/0/0.80]" {
		t.Fatalf("stale UnavailableInterfaces = %s, want [ge-0/0/0 ge-0/0/0.50 ge-0/0/0.80]", got)
	}

	// Child present WITHOUT its bound parent row in config/rows MUST remain partial.
	dp.stale = false
	dp.scope = dpuserspace.BindingIfindexScope{
		BoundParents:         map[int]struct{}{10: {}},
		ChildParentByIfindex: map[int]int{11: 10},
	}
	cfgChildOnly := &config.Config{
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"ge-0/0/0.50": {Name: "ge-0/0/0.50"},
				"fxp0":        {Name: "fxp0"},
			},
		},
	}
	srvChildOnly := &Server{
		dp:          dp,
		rateHistory: NewRateHistory(),
		nicStatsFn:  func(string) nicstats.HWDrops { return nicstats.HWDrops{} },
	}
	srvChildOnly.rateHistory.Observe(t0, srvChildOnly.collectRateRows(cfgChildOnly, mkLinks(1000)), 0)
	srvChildOnly.rateHistory.Observe(t0.Add(1*time.Second), srvChildOnly.collectRateRows(cfgChildOnly, mkLinks(1500)), 0)
	if !srvChildOnly.rateHistory.Query(10*time.Minute, "").PartialTotal {
		t.Fatal("VLAN child without bound parent row in Total left PartialTotal=false, want true")
	}
}
