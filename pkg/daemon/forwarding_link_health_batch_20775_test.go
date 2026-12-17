package daemon

import (
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/psaab/xpf/pkg/forwarding"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

func mkBatchTestLink20775(idx int, name string, up bool) netlink.Link {
	attrs := netlink.LinkAttrs{Index: idx, Name: name}
	if up {
		attrs.OperState = netlink.OperUp
		attrs.RawFlags = unix.IFF_LOWER_UP
		attrs.Flags = net.FlagUp
	} else {
		attrs.OperState = netlink.OperDown
	}
	return &netlink.Dummy{LinkAttrs: attrs}
}

// TestSyncForwardingLinkHealthBatches16InterfacesSinglePush20775 pins #20775:
// a single link census changing 16 distinct member interfaces must compile and
// publish forwarding groups exactly once with all final member states coherent,
// emit zero callbacks on an identical repeat census, publish once on a full
// OnGap resync flip, and preserve immediate single-event publication.
func TestSyncForwardingLinkHealthBatches16InterfacesSinglePush20775(t *testing.T) {
	const memberCount = 16

	members := make([]forwarding.MemberSpec, memberCount)
	for i := 0; i < memberCount; i++ {
		members[i] = forwarding.MemberSpec{
			Name:      fmt.Sprintf("m%02d", i),
			Interface: fmt.Sprintf("ge-0/0/%d.0", i),
			NextHop:   netip.AddrFrom4([4]byte{192, 0, 2, byte(i + 1)}),
			Weight:    100,
		}
	}

	mgr := forwarding.NewManager()
	if err := mgr.ApplyConfig(forwarding.ProgramConfig{
		Groups: []forwarding.GroupSpec{{
			Name:    "wan-batch",
			Members: members,
		}},
		Policies: []forwarding.PolicySpec{{
			Name:       "steer-batch",
			Interfaces: []string{"ge-0/1/0.0"},
			Terms:      []forwarding.TermSpec{{Name: "t1", Group: "wan-batch"}},
		}},
	}); err != nil {
		t.Fatalf("ApplyConfig: %v", err)
	}

	var (
		mu     sync.Mutex
		pushes []forwarding.ProgramDataplaneSpec
		links  []netlink.Link
		wantUp = make(map[string]bool, memberCount)
	)
	mgr.SetDataplaneHooks(
		func(spec forwarding.ProgramDataplaneSpec) {
			mu.Lock()
			pushes = append(pushes, spec)
			mu.Unlock()
		},
		nil,
		nil,
	)

	d := &Daemon{
		linkStateList: func() ([]netlink.Link, error) {
			mu.Lock()
			defer mu.Unlock()
			out := make([]netlink.Link, len(links))
			copy(out, links)
			return out, nil
		},
	}
	d.fwdMgr.Store(mgr)

	assertSpecMatches := func(step string, spec forwarding.ProgramDataplaneSpec, expected map[string]bool) {
		t.Helper()
		if len(spec.Groups) != 1 || len(spec.Groups[0].Members) != memberCount {
			t.Fatalf("%s: pushed spec groups = %+v, want 1 group with %d members", step, spec.Groups, memberCount)
		}
		for _, m := range spec.Groups[0].Members {
			if want := expected[m.Name]; m.Live != want {
				t.Fatalf("%s: member %s Live=%v, want %v (#20775)", step, m.Name, m.Live, want)
			}
		}
	}

	// 1. First census changes all 16 member interfaces (even UP, odd < 12 DOWN,
	// odd >= 12 absent from census): MUST produce exactly 1 dataplane push
	// containing all 16 coherent final states.
	mu.Lock()
	links = nil
	for i := 0; i < memberCount; i++ {
		mName := fmt.Sprintf("m%02d", i)
		linuxName := fmt.Sprintf("ge-0-0-%d", i)
		up := i%2 == 0
		wantUp[mName] = up
		if !up && i >= 12 {
			continue // absent from census -> treated as down (#20169)
		}
		links = append(links, mkBatchTestLink20775(i+10, linuxName, up))
	}
	mu.Unlock()

	d.syncForwardingLinkHealthWithConfig(mgr, nil)

	mu.Lock()
	gotCount := len(pushes)
	var firstSpec forwarding.ProgramDataplaneSpec
	if gotCount > 0 {
		firstSpec = pushes[gotCount-1]
	}
	mu.Unlock()
	if gotCount != 1 {
		t.Fatalf("16-interface changed census triggered %d dataplane pushes, want 1 (#20775)", gotCount)
	}
	assertSpecMatches("initial-16-census", firstSpec, wantUp)

	// 2. Identical repeat census MUST trigger zero additional pushes.
	d.syncForwardingLinkHealthWithConfig(mgr, nil)
	mu.Lock()
	gotCount = len(pushes)
	mu.Unlock()
	if gotCount != 1 {
		t.Fatalf("identical repeat census triggered %d total pushes, want 1 (#20775)", gotCount)
	}

	// 3. Full OnGap resync flipping all 16 member interfaces MUST trigger
	// exactly 1 additional push with all 16 inverted states.
	mu.Lock()
	links = nil
	for i := 0; i < memberCount; i++ {
		mName := fmt.Sprintf("m%02d", i)
		linuxName := fmt.Sprintf("ge-0-0-%d", i)
		up := i%2 == 1
		wantUp[mName] = up
		links = append(links, mkBatchTestLink20775(i+10, linuxName, up))
	}
	mu.Unlock()

	d.resyncForwardingLinkHealth()

	mu.Lock()
	gotCount = len(pushes)
	secondSpec := pushes[gotCount-1]
	mu.Unlock()
	if gotCount != 2 {
		t.Fatalf("16-interface resync flip triggered %d total pushes, want 2 (#20775)", gotCount)
	}
	assertSpecMatches("resync-16-flip", secondSpec, wantUp)

	// 4. Subsequent real single-link RTNL event still fires 1 immediate push.
	wantUp["m00"] = true
	d.updateForwardingLinkHealth(netlink.LinkUpdate{
		IfInfomsg: nl.IfInfomsg{IfInfomsg: unix.IfInfomsg{Family: unix.AF_UNSPEC}},
		Header:    unix.NlMsghdr{Type: unix.RTM_NEWLINK},
		Link:      mkBatchTestLink20775(10, "ge-0-0-0", true),
	})

	mu.Lock()
	gotCount = len(pushes)
	thirdSpec := pushes[gotCount-1]
	mu.Unlock()
	if gotCount != 3 {
		t.Fatalf("single-link event after batched census triggered %d total pushes, want 3 (#20775)", gotCount)
	}
	assertSpecMatches("single-link-after-batch", thirdSpec, wantUp)
}

// TestSyncForwardingLinkHealthEmptyMembersSkipsCensus20775 verifies that
// syncForwardingLinkHealthWithConfig skips enumerating kernel links when no
// forwarding group member interfaces are configured.
func TestSyncForwardingLinkHealthEmptyMembersSkipsCensus20775(t *testing.T) {
	mgr := forwarding.NewManager()
	var calls atomic.Int32
	d := &Daemon{
		linkStateList: func() ([]netlink.Link, error) {
			calls.Add(1)
			return nil, nil
		},
	}
	d.syncForwardingLinkHealthWithConfig(mgr, nil)
	if got := calls.Load(); got != 0 {
		t.Fatalf("empty member sync called linkStateList %d times, want 0", got)
	}
}
