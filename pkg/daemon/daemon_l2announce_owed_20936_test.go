package daemon

import (
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/l2announce"
)

func TestComputeConfigAnnounceDiffSkipsRethAndTunnelsAndSetsIRBBVIMAC20936(t *testing.T) {
	cfg1 := &config.Config{
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"lo0": {
					Name:  "lo0",
					Units: map[int]*config.InterfaceUnit{0: {Number: 0, Addresses: []string{"127.0.0.1/8", "10.255.0.1/32"}}},
				},
				"reth0": {
					Name:            "reth0",
					RedundancyGroup: 1,
					Units:           map[int]*config.InterfaceUnit{0: {Number: 0, Addresses: []string{"10.99.0.1/24"}}},
				},
				"ge-0/0/7": {
					Name:            "ge-0/0/7",
					RedundantParent: "reth0",
					Units:           map[int]*config.InterfaceUnit{0: {Number: 0, Addresses: []string{"10.99.1.1/24"}}},
				},
				"st0": {
					Name:  "st0",
					Units: map[int]*config.InterfaceUnit{0: {Number: 0, Addresses: []string{"169.254.1.1/30"}}},
				},
				"gr-0/0/0": {
					Name:   "gr-0/0/0",
					Tunnel: &config.TunnelConfig{},
					Units:  map[int]*config.InterfaceUnit{0: {Number: 0, Addresses: []string{"169.254.2.1/30"}}},
				},
				"wg0": {
					Name:  "wg0",
					Units: map[int]*config.InterfaceUnit{0: {Number: 0, Addresses: []string{"169.254.3.1/30"}}},
				},
				"fab0": {
					Name:              "fab0",
					LocalFabricMember: "fab0",
					Units:             map[int]*config.InterfaceUnit{0: {Number: 0, Addresses: []string{"10.254.0.1/30"}}},
				},
				"ge-0/0/0": {
					Name:  "ge-0/0/0",
					Units: map[int]*config.InterfaceUnit{0: {Number: 0, Addresses: []string{"10.0.0.1/24", "2001:db8::1/64"}}},
				},
				"ge-0/0/1": {
					Name:  "ge-0/0/1",
					Units: map[int]*config.InterfaceUnit{0: {Number: 0}},
				},
				"irb": {
					Name:  "irb",
					Units: map[int]*config.InterfaceUnit{100: {Number: 100, Addresses: []string{"10.100.0.1/24"}}},
				},
			},
		},
		BridgeDomains: []*config.BridgeDomainConfig{
			{
				Name:             "bd100",
				RoutingInterface: "irb.100",
				BviMAC:           "02:bf:bd:10:20:30",
				Members:          []string{"ge-0/0/1.0"},
			},
		},
	}

	// 1. Initial commit: ONLY ge-0-0-0 and irb.100 emit; reth0, RETH member, lo0, st0, gr-0/0/0, wg0, fab0 are skipped!
	commits, _ := ComputeConfigAnnounceDiff20936(nil, cfg1)
	if len(commits) != 2 {
		t.Fatalf("expected 2 initial commits (ge-0-0-0 + irb.100), got %d: %+v", len(commits), commits)
	}
	byIf := map[string]l2announce.OwedInterfaceCommit{}
	for _, c := range commits {
		byIf[c.LogicalIf] = c
	}
	for _, forbidden := range []string{"lo0", "reth0", "ge-0-0-7", "st0", "gr-0-0-0", "wg0", "fab0"} {
		if _, found := byIf[forbidden]; found {
			t.Fatalf("interface %q MUST NOT emit owed GARP/NA on commit", forbidden)
		}
	}
	if got := byIf["ge-0-0-0"]; len(got.Addrs) != 2 {
		t.Fatalf("expected 2 addresses on ge-0-0-0, got %+v", got.Addrs)
	}
	if got := byIf["irb.100"]; !got.IsIRB || got.SourceMAC.String() != "02:bf:bd:10:20:30" || len(got.Links) != 1 || got.Links[0].Port != "ge-0-0-1" {
		t.Fatalf("unexpected irb.100 commit (must carry BVI MAC): %+v", got)
	}

	// 2. Adding a new IRB bridge member ge-0/0/2.0 MUST carry FULL Links [ge-0-0-1, ge-0-0-2]
	//    AND ForceRepeatLinks = [ge-0-0-2] so existing waiting members are preserved!
	cfg2 := &config.Config{
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"ge-0/0/0": cfg1.Interfaces.Interfaces["ge-0/0/0"],
				"ge-0/0/1": cfg1.Interfaces.Interfaces["ge-0/0/1"],
				"ge-0/0/2": {
					Name:  "ge-0/0/2",
					Units: map[int]*config.InterfaceUnit{0: {Number: 0}},
				},
				"irb": cfg1.Interfaces.Interfaces["irb"],
			},
		},
		BridgeDomains: []*config.BridgeDomainConfig{
			{
				Name:             "bd100",
				RoutingInterface: "irb.100",
				BviMAC:           "02:bf:bd:10:20:30",
				Members:          []string{"ge-0/0/1.0", "ge-0/0/2.0"},
			},
		},
	}
	commitsMember, _ := ComputeConfigAnnounceDiff20936(cfg1, cfg2)
	if len(commitsMember) != 1 {
		t.Fatalf("expected 1 commit for newly joined IRB member, got %d: %+v", len(commitsMember), commitsMember)
	}
	c := commitsMember[0]
	if c.LogicalIf != "irb.100" || c.SourceMAC.String() != "02:bf:bd:10:20:30" || len(c.Links) != 2 || len(c.ForceRepeatLinks) != 1 || c.ForceRepeatLinks[0].Port != "ge-0-0-2" {
		t.Fatalf("unexpected new-member IRB commit: %+v", c)
	}
	if len(c.Addrs) != 1 || c.Addrs[0] != netip.MustParseAddr("10.100.0.1") {
		t.Fatalf("expected irb.100 address 10.100.0.1, got %+v", c.Addrs)
	}
}

func TestDaemonOwedL2AnnounceBootRestartAndNetlinkLinkUp20936(t *testing.T) {
	now := time.Date(2026, 12, 17, 4, 20, 0, 0, time.UTC)
	linksUp := map[string]bool{
		"ge-0-0-0": true,
		"ge-0-0-1": false,
	}
	var (
		mu    sync.Mutex
		sents []string
	)
	tr := l2announce.NewOwedTracker(l2announce.OwedTrackerOptions{
		DisableBackgroundPoller: true,
		Now:                     func() time.Time { return now },
		LinkUpFn:                func(port string) bool { return linksUp[port] },
		SendGARPFn: func(iface string, ip net.IP, count int, stillValid l2announce.BurstStillValid) error {
			mu.Lock()
			sents = append(sents, "arp:"+iface+":"+ip.String())
			mu.Unlock()
			return nil
		},
		SendNAFn: func(iface string, ip net.IP, count int, stillValid l2announce.BurstStillValid) error {
			mu.Lock()
			sents = append(sents, "na:"+iface+":"+ip.String())
			mu.Unlock()
			return nil
		},
	})
	d := &Daemon{}
	cleanup := d.setOwedL2AnnounceTrackerForTesting20936(tr)
	defer cleanup()

	cfg := &config.Config{
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"ge-0/0/0": {
					Name:  "ge-0/0/0",
					Units: map[int]*config.InterfaceUnit{0: {Number: 0, Addresses: []string{"10.0.0.1/24"}}},
				},
				"ge-0/0/1": {
					Name:  "ge-0/0/1",
					Units: map[int]*config.InterfaceUnit{0: {Number: 0, Addresses: []string{"192.0.2.1/24"}}},
				},
			},
		},
	}

	// First apply after daemon boot passes restarted=true -> ge-0-0-0 emits step 0 AND stays queued for {1..32}s!
	d.reconcileOwedL2Announce20936(cfg)
	if tr.PendingCount() != 2 {
		t.Fatalf("expected 2 pending debts after boot apply (ge-0-0-0 repeating + ge-0-0-1 waiting), got %d", tr.PendingCount())
	}

	// Drive ge-0-0-0 through all 7 steps until its boot debt clears.
	for _, off := range []time.Duration{1 * time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second, 16 * time.Second, 32 * time.Second} {
		tr.Tick(now.Add(off))
	}
	if tr.PendingCount() != 1 {
		t.Fatalf("expected only ge-0-0-1 pending after ge-0-0-0 finished boot steps, got %d", tr.PendingCount())
	}

	// AF_BRIDGE event MUST be ignored.
	d.notifyOwedL2AnnounceLinkUpdate20936(netlink.LinkUpdate{
		Header:    unix.NlMsghdr{Type: unix.RTM_NEWLINK},
		IfInfomsg: nl.IfInfomsg{IfInfomsg: unix.IfInfomsg{Family: unix.AF_BRIDGE}},
		Link:      &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "ge-0-0-0", Flags: net.FlagUp, RawFlags: unix.IFF_RUNNING}},
	})
	if tr.PendingCount() != 1 {
		t.Fatalf("AF_BRIDGE event must be ignored, pending=%d", tr.PendingCount())
	}

	// Carrier flap down -> up on ge-0-0-0 MUST re-arm ge-0-0-0 via notifyOwedL2AnnounceLinkUpdate20936!
	now = now.Add(40 * time.Second)
	d.notifyOwedL2AnnounceLinkUpdate20936(netlink.LinkUpdate{
		Header:    unix.NlMsghdr{Type: unix.RTM_NEWLINK},
		IfInfomsg: nl.IfInfomsg{IfInfomsg: unix.IfInfomsg{Family: unix.AF_UNSPEC}},
		Link:      &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "ge-0-0-0", Flags: net.FlagUp, RawFlags: 0, OperState: netlink.OperDown}},
	})
	d.notifyOwedL2AnnounceLinkUpdate20936(netlink.LinkUpdate{
		Header:    unix.NlMsghdr{Type: unix.RTM_NEWLINK},
		IfInfomsg: nl.IfInfomsg{IfInfomsg: unix.IfInfomsg{Family: unix.AF_UNSPEC}},
		Link:      &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "ge-0-0-0", Flags: net.FlagUp, RawFlags: unix.IFF_RUNNING, OperState: netlink.OperUp}},
	})
	if tr.PendingCount() != 2 {
		t.Fatalf("expected ge-0-0-0 re-armed after netlink down->up transition, pending=%d", tr.PendingCount())
	}
}

func TestComputeConfigAnnounceDiffSkipsIRBOverReth20936(t *testing.T) {
	cfg := &config.Config{
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"reth0": {
					Name:            "reth0",
					RedundancyGroup: 1,
					Units: map[int]*config.InterfaceUnit{
						100: {Number: 100, VlanID: 100, FamilyBridge: true},
					},
				},
				"ge-0/0/1": {
					Name:            "ge-0/0/1",
					RedundantParent: "reth0",
					Units: map[int]*config.InterfaceUnit{
						100: {Number: 100, VlanID: 100, FamilyBridge: true},
					},
				},
				"irb": {
					Name: "irb",
					Units: map[int]*config.InterfaceUnit{
						10: {Number: 10, Addresses: []string{"10.10.0.1/24", "2001:db8:10::1/64"}},
						11: {Number: 11, Addresses: []string{"10.11.0.1/24"}},
					},
				},
			},
		},
		BridgeDomains: []*config.BridgeDomainConfig{
			{
				Name:             "bd10",
				RoutingInterface: "irb.10",
				Members:          []string{"reth0.100"},
			},
			{
				Name:             "bd11",
				RoutingInterface: "irb.11",
				Members:          []string{"ge-0/0/1.100"},
			},
		},
	}

	commits, snapshots := ComputeConfigAnnounceDiff20936(nil, cfg)
	if len(commits) != 0 {
		t.Fatalf("IRB-over-RETH bridge domains MUST produce 0 owed commits, got %+v", commits)
	}
	if len(snapshots) != 0 {
		t.Fatalf("IRB-over-RETH bridge domains MUST produce 0 owed snapshots (no 0-member debt or link-up re-arm), got %+v", snapshots)
	}

	// Verify daemon reconcile + link-up on reth0.100 or member ge-0-0-1.100 emits zero frames.
	emitted := 0
	tr := l2announce.NewOwedTracker(l2announce.OwedTrackerOptions{
		DisableBackgroundPoller: true,
		LinkUpFn:                func(string) bool { return true },
		SendGARPFn:              func(string, net.IP, int, l2announce.BurstStillValid) error { emitted++; return nil },
		SendGARPWithMACFn:       func(string, net.IP, net.HardwareAddr, int, l2announce.BurstStillValid) error { emitted++; return nil },
		SendNAFn:                func(string, net.IP, int, l2announce.BurstStillValid) error { emitted++; return nil },
		SendNAWithMACFn:         func(string, net.IP, net.HardwareAddr, int, l2announce.BurstStillValid) error { emitted++; return nil },
	})
	d := &Daemon{}
	cleanup := d.setOwedL2AnnounceTrackerForTesting20936(tr)
	defer cleanup()

	d.reconcileOwedL2Announce20936(cfg)
	tr.NotifyLinkUp("reth0.100")
	tr.NotifyLinkUp("ge-0-0-1.100")
	if emitted != 0 || tr.PendingCount() != 0 {
		t.Fatalf("IRB-over-RETH emitted=%d pending=%d, want 0/0", emitted, tr.PendingCount())
	}
}
