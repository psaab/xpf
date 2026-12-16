package daemon

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/forwarding"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func TestTransitGateLinkWatchOnGapResyncsForwardingMemberHealth20169(t *testing.T) {
	var (
		mu         sync.Mutex
		links      []netlink.Link
		pushedProg forwarding.ProgramDataplaneSpec
		pushCount  int
	)
	mkLink := func(name string, up bool) netlink.Link {
		attrs := netlink.LinkAttrs{Name: name}
		if up {
			attrs.OperState = netlink.OperUp
			attrs.RawFlags = unix.IFF_LOWER_UP
			attrs.Flags = net.FlagUp
		} else {
			attrs.OperState = netlink.OperDown
		}
		return &netlink.Dummy{LinkAttrs: attrs}
	}

	d := &Daemon{
		linkStateList: func() ([]netlink.Link, error) {
			mu.Lock()
			defer mu.Unlock()
			out := make([]netlink.Link, len(links))
			copy(out, links)
			return out, nil
		},
	}

	mgr := forwarding.NewManager()
	mgr.SetDataplaneHooks(
		func(spec forwarding.ProgramDataplaneSpec) {
			mu.Lock()
			pushedProg = spec
			pushCount++
			mu.Unlock()
		},
		nil,
		nil,
	)
	if err := mgr.ApplyConfig(forwarding.ProgramConfig{
		Groups: []forwarding.GroupSpec{{
			Name: "wan",
			Members: []forwarding.MemberSpec{
				{Name: "isp-a", Interface: "ge-0/0/1.0", NextHop: netip.MustParseAddr("192.0.2.1"), Weight: 100},
			},
		}},
		Policies: []forwarding.PolicySpec{{
			Name:       "steer",
			Interfaces: []string{"ge-0/0/0.0"},
			Terms:      []forwarding.TermSpec{{Name: "t1", Group: "wan"}},
		}},
	}); err != nil {
		t.Fatalf("ApplyConfig: %v", err)
	}
	d.fwdMgr.Store(mgr)

	memberLive := func() bool {
		mu.Lock()
		defer mu.Unlock()
		if len(pushedProg.Groups) != 1 || len(pushedProg.Groups[0].Members) != 1 {
			t.Fatalf("unexpected pushed program: %+v", pushedProg)
		}
		return pushedProg.Groups[0].Members[0].Live
	}

	// Drive one watch subscription that immediately closes its update channel
	// (simulating initial subscribe or ENOBUFS resubscription gap).
	runGap := func() {
		t.Helper()
		d.transitGateLinkSubscribe = func(ch chan<- netlink.LinkUpdate, _ <-chan struct{}, _ func(error)) error {
			close(ch)
			return nil
		}
		refreshWake := make(chan string, 1)
		if !d.runTransitGateLinkSubscription(context.Background(), refreshWake) {
			t.Fatal("expected runTransitGateLinkSubscription to request retry on closed channel")
		}
	}

	// 1. Initial subscribe catches boot-window down transition before watch started.
	mu.Lock()
	links = []netlink.Link{mkLink("ge-0-0-1", false)}
	mu.Unlock()
	runGap()
	if memberLive() {
		t.Fatal("initial OnGap did not mark down forwarding-group member as Live=false")
	}

	// 2. Missed down->up transition across ENOBUFS gap restores Live=true.
	mu.Lock()
	links = []netlink.Link{mkLink("ge-0-0-1", true)}
	mu.Unlock()
	runGap()
	if !memberLive() {
		t.Fatal("OnGap resubscribe did not restore recovered member to Live=true")
	}

	// 3. Missed up->down transition across ENOBUFS gap marks Live=false.
	mu.Lock()
	links = []netlink.Link{mkLink("ge-0-0-1", false)}
	mu.Unlock()
	runGap()
	if memberLive() {
		t.Fatal("OnGap resubscribe did not mark down member as Live=false")
	}

	// 4. Bring back up, then delete interface completely (missed RTM_DELLINK):
	// absent link in census must be treated as down (Live=false).
	mu.Lock()
	links = []netlink.Link{mkLink("ge-0-0-1", true)}
	mu.Unlock()
	runGap()
	if !memberLive() {
		t.Fatal("expected member Live=true before deletion test")
	}
	mu.Lock()
	links = nil
	mu.Unlock()
	runGap()
	if memberLive() {
		t.Fatal("OnGap resubscribe left absent/deleted member Live=true")
	}
}

func TestForwardingLinkHealthResolvesVLANRemappedAndRETHInterfaces20169(t *testing.T) {
	cfg := &config.Config{
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"ge-0/0/1": {
					Name: "ge-0/0/1",
					Units: map[int]*config.InterfaceUnit{
						10: {Number: 10, VlanID: 100},
					},
				},
				"ge-0/0/2": {
					Name:            "ge-0/0/2",
					RedundantParent: "reth0",
				},
				"reth0": {
					Name: "reth0",
					Units: map[int]*config.InterfaceUnit{
						0: {Number: 0},
					},
				},
			},
		},
	}

	mgr := forwarding.NewManager()
	if err := mgr.ApplyConfig(forwarding.ProgramConfig{
		Groups: []forwarding.GroupSpec{
			{
				Name: "wan",
				Members: []forwarding.MemberSpec{
					{Name: "vlan-m", Interface: "ge-0/0/1.10", NextHop: netip.MustParseAddr("192.0.2.1"), Weight: 100},
					{Name: "reth-m", Interface: "reth0.0", NextHop: netip.MustParseAddr("192.0.2.2"), Weight: 100},
				},
			},
		},
	}); err != nil {
		t.Fatalf("ApplyConfig: %v", err)
	}

	mkLink := func(name string, up bool) netlink.Link {
		attrs := netlink.LinkAttrs{Name: name}
		if up {
			attrs.OperState = netlink.OperUp
			attrs.RawFlags = unix.IFF_LOWER_UP
			attrs.Flags = net.FlagUp
		} else {
			attrs.OperState = netlink.OperDown
		}
		return &netlink.Dummy{LinkAttrs: attrs}
	}

	var mu sync.Mutex
	links := []netlink.Link{
		mkLink("ge-0-0-1.100", true),
		mkLink("ge-0-0-2", true),
	}
	d := &Daemon{
		linkStateList: func() ([]netlink.Link, error) {
			mu.Lock()
			defer mu.Unlock()
			return append([]netlink.Link(nil), links...), nil
		},
	}
	d.fwdMgr.Store(mgr)

	liveByName := func() map[string]bool {
		out := make(map[string]bool)
		for _, m := range mgr.DataplaneSpec().Groups[0].Members {
			out[m.Name] = m.Live
		}
		return out
	}

	// Both resolved kernel links up -> both VLAN-remapped and RETH members MUST stay Live=true.
	d.syncForwardingLinkHealthWithConfig(mgr, cfg)
	if got := liveByName(); !got["vlan-m"] || !got["reth-m"] {
		t.Fatalf("resolved VLAN/RETH members marked down when kernel links are up: %+v", got)
	}

	// Bring ge-0-0-1.100 down and remove ge-0-0-2 -> both MUST transition to Live=false.
	mu.Lock()
	links = []netlink.Link{mkLink("ge-0-0-1.100", false)}
	mu.Unlock()
	d.syncForwardingLinkHealthWithConfig(mgr, cfg)
	if got := liveByName(); got["vlan-m"] || got["reth-m"] {
		t.Fatalf("down/absent VLAN/RETH members stayed Live=true: %+v", got)
	}

	// Direct match helper parity for live netlink updates.
	if !memberIfaceMatchesLinux(cfg, "ge-0/0/1.10", "ge-0-0-1.100") {
		t.Fatal("memberIfaceMatchesLinux failed to match VLAN-remapped ge-0/0/1.10 -> ge-0-0-1.100")
	}
	if !memberIfaceMatchesLinux(cfg, "reth0.0", "ge-0-0-2") {
		t.Fatal("memberIfaceMatchesLinux failed to match RETH reth0.0 -> ge-0-0-2")
	}
}
