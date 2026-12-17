package daemon

import (
	"net"
	"net/netip"
	"path/filepath"
	"sync"
	"testing"

	"github.com/psaab/xpf/pkg/configstore"
	"github.com/psaab/xpf/pkg/forwarding"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func TestForwardingLinkHealthSiblingVLANIsolation20664(t *testing.T) {
	// Configure unit 10 -> VLAN 100 (resolves to ge-0-0-1.100) alongside a live
	// sibling unit 20 -> VLAN 10 (resolves to ge-0-0-1.10, which matches the
	// lexical LinuxIfName("ge-0/0/1.10") fallback!).
	store, err := configstore.New(filepath.Join(t.TempDir(), "xpf.conf"))
	if err != nil {
		t.Fatalf("configstore.New: %v", err)
	}
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	cfgText := `interfaces {
    ge-0/0/1 {
        vlan-tagging;
        unit 10 {
            vlan-id 100;
            family inet {
                address 192.0.2.2/24;
            }
        }
        unit 20 {
            vlan-id 10;
            family inet {
                address 198.51.100.2/24;
            }
        }
    }
}
`
	if err := store.LoadOverride(cfgText); err != nil {
		t.Fatalf("LoadOverride: %v", err)
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}
	store.ExitConfigure()
	cfg := store.ActiveConfig()

	if got := cfg.ResolveKernelIfName("ge-0/0/1.10"); got != "ge-0-0-1.100" {
		t.Fatalf("ResolveKernelIfName(ge-0/0/1.10) = %q, want ge-0-0-1.100", got)
	}
	if got := cfg.ResolveKernelIfName("ge-0/0/1.20"); got != "ge-0-0-1.10" {
		t.Fatalf("ResolveKernelIfName(ge-0/0/1.20) = %q, want ge-0-0-1.10", got)
	}

	mgr := forwarding.NewManager()
	if err := mgr.ApplyConfig(forwarding.ProgramConfig{
		Groups: []forwarding.GroupSpec{{
			Name: "wan",
			Members: []forwarding.MemberSpec{
				{Name: "vlan100-m", Interface: "ge-0/0/1.10", NextHop: netip.MustParseAddr("192.0.2.1"), Weight: 100},
			},
		}},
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
		mkLink("ge-0-0-1.10", true),
	}
	d := &Daemon{
		store: store,
		linkStateList: func() ([]netlink.Link, error) {
			mu.Lock()
			defer mu.Unlock()
			return append([]netlink.Link(nil), links...), nil
		},
	}
	d.fwdMgr.Store(mgr)

	memberLive := func() bool {
		return mgr.DataplaneSpec().Groups[0].Members[0].Live
	}

	// Direct matcher checks: configured unit 10 -> VLAN 100 MUST match ONLY .100.
	if !memberIfaceMatchesLinux(cfg, "ge-0/0/1.10", "ge-0-0-1.100") {
		t.Fatal("memberIfaceMatchesLinux did not match resolved ge-0-0-1.100")
	}
	if memberIfaceMatchesLinux(cfg, "ge-0/0/1.10", "ge-0-0-1.10") {
		t.Fatal("memberIfaceMatchesLinux falsely matched sibling VLAN device ge-0-0-1.10")
	}
	if memberIfaceMatchesLinux(cfg, "ge-0/0/1.10", "ge-0/0/1.10") {
		t.Fatal("memberIfaceMatchesLinux falsely matched literal authored name when resolved to ge-0-0-1.100")
	}

	// 1. Seed initial census with both .100 and .10 up -> member Live=true.
	d.syncForwardingLinkHealthWithConfig(mgr, cfg)
	if !memberLive() {
		t.Fatal("member should be Live=true when ge-0-0-1.100 is up")
	}

	// 2. Live RTM_DELLINK on sibling .10 while .100 remains up MUST leave member Live=true.
	d.updateForwardingLinkHealth(netlink.LinkUpdate{
		Header: unix.NlMsghdr{Type: unix.RTM_DELLINK},
		Link:   mkLink("ge-0-0-1.10", false),
	})
	if !memberLive() {
		t.Fatal("sibling RTM_DELLINK on ge-0-0-1.10 falsely marked unit-10/VLAN-100 member down")
	}

	// 3. Census with .10 removed and .100 still up MUST keep member Live=true.
	mu.Lock()
	links = []netlink.Link{mkLink("ge-0-0-1.100", true)}
	mu.Unlock()
	d.syncForwardingLinkHealthWithConfig(mgr, cfg)
	if !memberLive() {
		t.Fatal("census with only ge-0-0-1.100 up falsely marked member down")
	}

	// 4. Live RTM_DELLINK on .100 while .10 remains up MUST mark member Live=false.
	d.updateForwardingLinkHealth(netlink.LinkUpdate{
		Header: unix.NlMsghdr{Type: unix.RTM_DELLINK},
		Link:   mkLink("ge-0-0-1.100", false),
	})
	if memberLive() {
		t.Fatal("RTM_DELLINK on ge-0-0-1.100 did not mark unit-10/VLAN-100 member down")
	}

	// 5. Census with .100 absent and sibling .10 UP MUST keep member Live=false
	// (must NOT fall back to sibling .10!).
	mu.Lock()
	links = []netlink.Link{mkLink("ge-0-0-1.10", true)}
	mu.Unlock()
	d.syncForwardingLinkHealthWithConfig(mgr, cfg)
	if memberLive() {
		t.Fatal("census fell back to live sibling ge-0-0-1.10 when ge-0-0-1.100 was absent")
	}

	// 6. Live RTM_NEWLINK (up) on sibling .10 while .100 is absent MUST keep member Live=false.
	d.updateForwardingLinkHealth(netlink.LinkUpdate{
		Header: unix.NlMsghdr{Type: unix.RTM_NEWLINK},
		Link:   mkLink("ge-0-0-1.10", true),
	})
	if memberLive() {
		t.Fatal("sibling RTM_NEWLINK on ge-0-0-1.10 falsely revived absent unit-10/VLAN-100 member")
	}

	// 7. Unresolved lexical fallback control (cfg == nil): ge-0/0/1.0 still matches ge-0-0-1.
	if !memberIfaceMatchesLinux(nil, "ge-0/0/1.0", "ge-0-0-1") {
		t.Fatal("unresolved lexical fallback failed for nil config ge-0/0/1.0 -> ge-0-0-1")
	}
	if up, ok := matchKernelLinkHealth(nil, "ge-0/0/1.0", map[string]bool{"ge-0-0-1": true}); !ok || !up {
		t.Fatalf("unresolved census fallback = (%v, %v), want (true, true)", up, ok)
	}
}
