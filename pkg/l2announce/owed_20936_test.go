package l2announce

import (
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"
)

type recordedAnnounce20936 struct {
	kind  string // "arp" or "na"
	iface string
	ip    string
}

func TestOwedTrackerImmediateCommitAndLinkUpExponentialRepeat20936(t *testing.T) {
	now := time.Date(2026, 12, 17, 4, 0, 0, 0, time.UTC)
	linksUp := map[string]bool{
		"ge-0-0-0": true,
		"ge-0-0-1": false,
	}
	var sent []recordedAnnounce20936

	tr := NewOwedTracker(OwedTrackerOptions{
		DisableBackgroundPoller: true,
		Now:                     func() time.Time { return now },
		LinkUpFn:                func(port string) bool { return linksUp[port] },
		SendGARPFn: func(iface string, ip net.IP, count int, stillValid BurstStillValid) error {
			if stillValid == nil || !stillValid() {
				t.Error("expected non-nil active stillValid predicate")
			}
			sent = append(sent, recordedAnnounce20936{kind: "arp", iface: iface, ip: ip.String()})
			return nil
		},
		SendNAFn: func(iface string, ip net.IP, count int, stillValid BurstStillValid) error {
			if stillValid == nil || !stillValid() {
				t.Error("expected non-nil active stillValid predicate")
			}
			sent = append(sent, recordedAnnounce20936{kind: "na", iface: iface, ip: ip.String()})
			return nil
		},
	})
	defer tr.Close()

	// 1. Commit on an UP link: announced immediately once (IPv4 GARP + IPv6 NA) and debt clears.
	ip4 := netip.MustParseAddr("10.0.0.1")
	ip6 := netip.MustParseAddr("2001:db8::1")
	tr.RecordCommit([]OwedInterfaceCommit{
		{
			LogicalIf:    "ge-0-0-0",
			Addrs:        []netip.Addr{ip4, ip6},
			CurrentAddrs: []netip.Addr{ip4, ip6},
			Links:        []OwedLinkRef{{Port: "ge-0-0-0"}},
		},
	}, false)
	if len(sent) != 2 {
		t.Fatalf("expected 2 immediate announcements on up link, got %d (%+v)", len(sent), sent)
	}
	if tr.PendingCount() != 0 {
		t.Fatalf("expected 0 pending debts after up-link commit, got %d", tr.PendingCount())
	}

	// 2. Commit on a DOWN link: waits until link-up, then delivers all 7 steps {0,1,2,4,8,16,32}s.
	sent = nil
	ipDown := netip.MustParseAddr("192.0.2.1")
	tr.RecordCommit([]OwedInterfaceCommit{
		{
			LogicalIf:    "ge-0-0-1",
			Addrs:        []netip.Addr{ipDown},
			CurrentAddrs: []netip.Addr{ipDown},
			Links:        []OwedLinkRef{{Port: "ge-0-0-1"}},
		},
	}, false)
	if len(sent) != 0 || tr.PendingCount() != 1 {
		t.Fatalf("expected down link to queue debt without sending: sent=%d pending=%d", len(sent), tr.PendingCount())
	}

	// Link stays down -> Tick emits nothing.
	now = now.Add(5 * time.Second)
	if n := tr.Tick(now); n != 0 {
		t.Fatalf("expected 0 emissions while link down, got %d", n)
	}

	// Link comes UP at t0 -> step 0 fires immediately; subsequent steps at +1, +2, +4, +8, +16, +32s.
	linksUp["ge-0-0-1"] = true
	t0 := now
	expectedOffsets := []time.Duration{
		0,
		1 * time.Second,
		2 * time.Second,
		4 * time.Second,
		8 * time.Second,
		16 * time.Second,
		32 * time.Second,
	}
	for idx, off := range expectedOffsets {
		now = t0.Add(off)
		n := tr.Tick(now)
		if n != 1 {
			t.Fatalf("step %d (offset %v): expected 1 emission, got %d", idx, off, n)
		}
		// Rate limit check: ticking 200ms later must NOT double-emit.
		if idx < len(expectedOffsets)-1 {
			if extra := tr.Tick(now.Add(200 * time.Millisecond)); extra != 0 {
				t.Fatalf("step %d (+200ms): unexpected extra emission %d", idx, extra)
			}
		}
	}
	if tr.PendingCount() != 0 {
		t.Fatalf("expected debt cleared after 32s final step, got %d pending", tr.PendingCount())
	}
}

func TestOwedTrackerFlapRestartAndAddressRemovalAndNewIRBMember20936(t *testing.T) {
	now := time.Date(2026, 12, 17, 4, 10, 0, 0, time.UTC)
	linksUp := map[string]bool{
		"ge-0-0-1": false,
		"ge-0-0-2": true,
	}
	var (
		mu   sync.Mutex
		sent []recordedAnnounce20936
	)
	tr := NewOwedTracker(OwedTrackerOptions{
		DisableBackgroundPoller: true,
		Now:                     func() time.Time { return now },
		LinkUpFn:                func(port string) bool { return linksUp[port] },
		SendGARPFn: func(iface string, ip net.IP, count int, stillValid BurstStillValid) error {
			mu.Lock()
			sent = append(sent, recordedAnnounce20936{kind: "arp", iface: iface, ip: ip.String()})
			mu.Unlock()
			return nil
		},
		SendNAFn: func(iface string, ip net.IP, count int, stillValid BurstStillValid) error {
			mu.Lock()
			sent = append(sent, recordedAnnounce20936{kind: "na", iface: iface, ip: ip.String()})
			mu.Unlock()
			return nil
		},
	})
	defer tr.Close()

	// 1. IRB with ZERO members keeps debt alive waiting for a bridge member.
	irbIP := netip.MustParseAddr("10.100.0.1")
	tr.RecordCommit([]OwedInterfaceCommit{
		{
			LogicalIf:    "irb.100",
			IsIRB:        true,
			Addrs:        []netip.Addr{irbIP},
			CurrentAddrs: []netip.Addr{irbIP},
			Links:        nil,
		},
	}, false)
	if tr.PendingCount() != 1 {
		t.Fatalf("expected 0-member IRB to retain debt, pending=%d", tr.PendingCount())
	}

	// 2. Adding a new IRB bridge member ge-0-0-1 (initially down) -> comes up -> flaps down -> restarts from step 0!
	tr.RecordCommit([]OwedInterfaceCommit{
		{
			LogicalIf:    "irb.100",
			IsIRB:        true,
			Addrs:        []netip.Addr{irbIP},
			CurrentAddrs: []netip.Addr{irbIP},
			Links:        []OwedLinkRef{{Port: "ge-0-0-1", Attach: "bd100:ge-0/0/1.0"}},
			ForceRepeat:  true,
		},
	}, false)
	linksUp["ge-0-0-1"] = true
	if n := tr.Tick(now); n != 1 {
		t.Fatalf("expected step 0 on ge-0-0-1 link-up, got %d", n)
	}
	now = now.Add(1 * time.Second)
	if n := tr.Tick(now); n != 1 {
		t.Fatalf("expected step 1 (+1s), got %d", n)
	}
	// Flap down before completing all 7 steps -> resets step to 0!
	linksUp["ge-0-0-1"] = false
	now = now.Add(500 * time.Millisecond)
	if n := tr.Tick(now); n != 0 {
		t.Fatalf("expected 0 emissions while flapped down, got %d", n)
	}
	// Back up -> restarts at step 0 (after Gap >= 1s from last send).
	linksUp["ge-0-0-1"] = true
	now = now.Add(1 * time.Second)
	if n := tr.Tick(now); n != 1 {
		t.Fatalf("expected restarted step 0 after flap recovery, got %d", n)
	}
	if tr.PendingCount() != 1 {
		t.Fatalf("expected debt still pending after flap restart, got %d", tr.PendingCount())
	}

	// 3. Removing the address via ReconcileState immediately drops the debt!
	tr.ReconcileState([]OwedInterfaceCommit{
		{
			LogicalIf:    "irb.100",
			IsIRB:        true,
			CurrentAddrs: nil,
			Links:        []OwedLinkRef{{Port: "ge-0-0-1", Attach: "bd100:ge-0/0/1.0"}},
		},
	})
	if tr.PendingCount() != 0 {
		t.Fatalf("expected debt dropped when IRB lost address, got %d", tr.PendingCount())
	}
}

func TestOwedTrackerIRBBVIMACPreservesExistingMembersAndNotifyLinkUp20936(t *testing.T) {
	now := time.Date(2026, 12, 17, 4, 30, 0, 0, time.UTC)
	linksUp := map[string]bool{
		"ge-0-0-0": true,
		"ge-0-0-1": false, // still down & waiting
		"ge-0-0-2": true,  // newly joined IRB member
	}
	bviMAC := net.HardwareAddr{0x02, 0xbf, 0xbd, 0x11, 0x22, 0x33}
	var gotMACs []string
	var gotPorts []string

	tr := NewOwedTracker(OwedTrackerOptions{
		DisableBackgroundPoller: true,
		Now:                     func() time.Time { return now },
		LinkUpFn:                func(port string) bool { return linksUp[port] },
		SendGARPFn: func(iface string, ip net.IP, count int, stillValid BurstStillValid) error {
			gotPorts = append(gotPorts, iface)
			gotMACs = append(gotMACs, "iface-mac")
			return nil
		},
		SendGARPWithMACFn: func(iface string, ip net.IP, srcMAC net.HardwareAddr, count int, stillValid BurstStillValid) error {
			gotPorts = append(gotPorts, iface)
			gotMACs = append(gotMACs, srcMAC.String())
			return nil
		},
		SendNAFn:        func(string, net.IP, int, BurstStillValid) error { return nil },
		SendNAWithMACFn: func(string, net.IP, net.HardwareAddr, int, BurstStillValid) error { return nil },
	})
	defer tr.Close()

	// 1. Plain up interface completes immediately, then flaps down->up -> NotifyLinkUp re-arms full schedule!
	ip0 := netip.MustParseAddr("10.0.0.1")
	tr.RecordCommit([]OwedInterfaceCommit{
		{
			LogicalIf:    "ge-0-0-0",
			Addrs:        []netip.Addr{ip0},
			CurrentAddrs: []netip.Addr{ip0},
			Links:        []OwedLinkRef{{Port: "ge-0-0-0"}},
		},
	}, false)
	if tr.PendingCount() != 0 {
		t.Fatalf("expected 0 pending after up commit, got %d", tr.PendingCount())
	}
	now = now.Add(2 * time.Second)
	if n := tr.NotifyLinkUp("ge-0-0-0"); n != 1 {
		t.Fatalf("expected NotifyLinkUp to re-arm and emit step 0, got %d", n)
	}
	if tr.PendingCount() != 1 {
		t.Fatalf("expected 1 pending debt after NotifyLinkUp for remaining {1..32}s steps, got %d", tr.PendingCount())
	}

	// 2. IRB with member ge-0-0-1 down, then member ge-0-0-2 added with ForceRepeatLinks:
	//    MUST send with BVI MAC on ge-0-0-2 AND preserve ge-0-0-1 waiting debt!
	gotPorts = nil
	gotMACs = nil
	irbIP := netip.MustParseAddr("10.100.0.1")
	m1 := OwedLinkRef{Port: "ge-0-0-1", Attach: "bd100:ge-0/0/1.0"}
	m2 := OwedLinkRef{Port: "ge-0-0-2", Attach: "bd100:ge-0/0/2.0"}
	tr.RecordCommit([]OwedInterfaceCommit{
		{
			LogicalIf:    "irb.100",
			IsIRB:        true,
			SourceMAC:    bviMAC,
			Addrs:        []netip.Addr{irbIP},
			CurrentAddrs: []netip.Addr{irbIP},
			Links:        []OwedLinkRef{m1},
		},
	}, false)
	tr.RecordCommit([]OwedInterfaceCommit{
		{
			LogicalIf:        "irb.100",
			IsIRB:            true,
			SourceMAC:        bviMAC,
			Addrs:            []netip.Addr{irbIP},
			CurrentAddrs:     []netip.Addr{irbIP},
			Links:            []OwedLinkRef{m1, m2},
			ForceRepeatLinks: []OwedLinkRef{m2},
		},
	}, false)
	if len(gotPorts) != 1 || gotPorts[0] != "ge-0-0-2" || gotMACs[0] != bviMAC.String() {
		t.Fatalf("expected IRB GARP on ge-0-0-2 with BVI MAC %s, got ports=%v macs=%v", bviMAC, gotPorts, gotMACs)
	}
	// Now ge-0-0-1 finally comes up -> its preserved waiting debt MUST fire with BVI MAC!
	linksUp["ge-0-0-1"] = true
	now = now.Add(2 * time.Second)
	gotPorts = nil
	gotMACs = nil
	tr.Tick(now)
	sawM1WithBVI := false
	for i := range gotPorts {
		if gotPorts[i] == "ge-0-0-1" && gotMACs[i] == bviMAC.String() {
			sawM1WithBVI = true
		}
	}
	if !sawM1WithBVI {
		t.Fatalf("preserved waiting IRB member ge-0-0-1 did not announce with BVI MAC %s: ports=%v macs=%v", bviMAC, gotPorts, gotMACs)
	}
}
