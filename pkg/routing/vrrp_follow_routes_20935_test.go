package routing

import (
	"errors"
	"net/netip"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func TestExtractConnectedSubnets20935(t *testing.T) {
	got := ExtractConnectedSubnets20935([]string{
		"192.0.2.1/24",
		"192.0.2.254/24",   // same subnet -> deduped
		"10.0.0.1/32",      // host route -> skipped
		"10.0.0.2",         // bare IP -> skipped
		"2001:db8:1::1/64", // IPv6 subnet
		"2001:db8:2::1/128",
	})
	want := []netip.Prefix{
		netip.MustParsePrefix("192.0.2.0/24"),
		netip.MustParsePrefix("2001:db8:1::/64"),
	}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got[%d] = %v, want %v", i, got[i], want[i])
		}
	}
}

func TestVRRPFollowRouteManagerLifecycle20935(t *testing.T) {
	mgr := NewVRRPFollowRouteManager(0)

	var (
		installed = map[string]netlink.Route{}
		onChanges [][]netip.Prefix
		failNext  error
	)
	mgr.linkByNameFn = func(name string) (netlink.Link, error) {
		return &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: name, Index: 42}}, nil
	}
	mgr.routeReplaceFn = func(r *netlink.Route) error {
		if failNext != nil {
			err := failNext
			failNext = nil
			return err
		}
		installed[r.Dst.String()] = *r
		return nil
	}
	mgr.routeDelFn = func(r *netlink.Route) error {
		if _, ok := installed[r.Dst.String()]; !ok {
			return unix.ESRCH
		}
		delete(installed, r.Dst.String())
		return nil
	}
	mgr.SetOnChange(func(active []netip.Prefix) {
		onChanges = append(onChanges, active)
	})

	key := "VI_ge-0-0-1_20_inet"
	if err := mgr.Activate(key, "ge-0-0-1", []string{"192.0.2.1/24", "198.51.100.1/24", "10.0.0.1/32"}); err != nil {
		t.Fatalf("Activate failed: %v", err)
	}
	if len(installed) != 2 {
		t.Fatalf("expected 2 connected routes installed, got %d (%v)", len(installed), installed)
	}
	r := installed["192.0.2.0/24"]
	if r.LinkIndex != 42 || r.Scope != netlink.SCOPE_LINK || r.Protocol != VRRPFollowRouteProtocol {
		t.Fatalf("unexpected installed route attrs: %+v", r)
	}
	if got := mgr.AllActiveSubnets(); len(got) != 2 {
		t.Fatalf("expected 2 active subnets, got %v", got)
	}

	// Update active VIP set (drop 198.51.100.0/24, keep 192.0.2.0/24).
	if err := mgr.Activate(key, "ge-0-0-1", []string{"192.0.2.1/24"}); err != nil {
		t.Fatalf("Activate update failed: %v", err)
	}
	if _, stillThere := installed["198.51.100.0/24"]; stillThere {
		t.Fatal("stale subnet 198.51.100.0/24 was not withdrawn on update")
	}
	if len(installed) != 1 {
		t.Fatalf("expected 1 route after update, got %d", len(installed))
	}

	// Deactivate withdraws remaining route cleanly.
	if err := mgr.Deactivate(key); err != nil {
		t.Fatalf("Deactivate failed: %v", err)
	}
	if len(installed) != 0 {
		t.Fatalf("expected 0 routes after Deactivate, got %d", len(installed))
	}
	if got := mgr.AllActiveSubnets(); len(got) != 0 {
		t.Fatalf("expected 0 active subnets after Deactivate, got %v", got)
	}
	if len(onChanges) != 3 {
		t.Fatalf("expected 3 onChange callbacks (activate, update, deactivate), got %d", len(onChanges))
	}

	// Fail-closed rollback when second prefix fails to install.
	calls := 0
	mgr.routeReplaceFn = func(r *netlink.Route) error {
		calls++
		if calls == 2 {
			return errors.New("injected netlink failure")
		}
		installed[r.Dst.String()] = *r
		return nil
	}
	if err := mgr.Activate(key, "ge-0-0-1", []string{"192.0.2.1/24", "203.0.113.1/24"}); err == nil {
		t.Fatal("expected error from failing routeReplaceFn")
	}
	if len(installed) != 0 {
		t.Fatalf("expected fail-closed rollback to remove partial route, got %v", installed)
	}
}
