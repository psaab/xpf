package userspace

import (
	"errors"
	"fmt"
	"net"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// TestReconcileConfiguredStaticKernelNeighbors20082 pins #20082:
//   - Configured static IPv4 ARP and IPv6 ND entries are installed into the
//     kernel neighbor table with State=NUD_PERMANENT.
//   - Idempotent re-reconcile issues no redundant netlink NeighSet calls.
//   - Updating a static MAC re-programs the NUD_PERMANENT entry with the new MAC.
//   - Removing or disabling a static entry deletes ONLY that config-authored
//     entry via NeighDel (leaving dynamic neighbors untouched).
//   - Synthetic LogicalOnly (including bondless RETH VLAN), lt-* loopback,
//     virtual IRB, and missing single-tag VLAN units never fall back to the
//     untagged parent NIC.
//   - Non-ENOENT/ESRCH NeighDel errors and failed MAC-update NeighSet calls
//     retain tracking in staticKernelNeighbors so subsequent reconciles retry
//     removal without leaking NUD_PERMANENT entries.
func TestReconcileConfiguredStaticKernelNeighbors20082(t *testing.T) {
	var sets []*netlink.Neigh
	var dels []*netlink.Neigh
	var setErr error
	var delErr error
	origSet := staticNeighborSetFn
	origDel := staticNeighborDelFn
	origLinkByName := neighborLinkByNameFn
	t.Cleanup(func() {
		staticNeighborSetFn = origSet
		staticNeighborDelFn = origDel
		neighborLinkByNameFn = origLinkByName
	})
	staticNeighborSetFn = func(n *netlink.Neigh) error {
		cp := *n
		sets = append(sets, &cp)
		return setErr
	}
	staticNeighborDelFn = func(n *netlink.Neigh) error {
		cp := *n
		dels = append(dels, &cp)
		return delErr
	}
	// Stub real kernel parent netdevs so any buggy fallthrough onto parent NICs
	// would deterministically surface as an unwanted LinkIndex installation.
	stubLinks := map[string]netlink.Link{
		"ge-0-0-1": &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: 11, Name: "ge-0-0-1"}},
		"ge-0-0-2": &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: 12, Name: "ge-0-0-2"}},
		"ge-0-0-3": &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: 13, Name: "ge-0-0-3"}},
		"ge-0-0-4": &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: 14, Name: "ge-0-0-4"}},
		"irb.10":   &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: 15, Name: "irb.10"}},
	}
	neighborLinkByNameFn = func(name string) (netlink.Link, error) {
		if l, ok := stubLinks[name]; ok {
			return l, nil
		}
		return nil, fmt.Errorf("not found: %s", name)
	}

	ifaces := []InterfaceSnapshot{
		{Name: "ge-0/0/1.0", LinuxName: "ge-0-0-1", Ifindex: 11, IsUnit: true},
		// Synthetic QinQ LogicalOnly
		{Name: "ge-0/0/2.100", LinuxName: config.QinQSubInterfaceName("ge-0-0-2", 100, 200), Ifindex: 900001, IsUnit: true, LogicalOnly: true},
		// Non-QinQ bondless RETH VLAN LogicalOnly
		{Name: "ge-0/0/3.50", LinuxName: "ge-0-0-3.50", Ifindex: 900002, IsUnit: true, LogicalOnly: true},
		// Pure virtual loopback lt-*
		{Name: "lt-0/0/0.1", LinuxName: "lt-0-0-0.1", Ifindex: 1000001, PeerIfindex: 1000002, IsUnit: true, LogicalOnly: true},
		// Virtual IRB band
		{Name: "irb.10", LinuxName: "irb.10", Ifindex: 1950010, IsUnit: true},
	}

	cfg := &config.Config{
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"ge-0/0/1": {
					Name: "ge-0/0/1",
					Units: map[int]*config.InterfaceUnit{
						0: {
							Number: 0,
							StaticNeighbors: []config.StaticNeighborEntry{
								{Family: "inet", IP: "192.0.2.9", MAC: "02:11:22:33:44:55"},
								{Family: "inet6", IP: "2001:db8::9", MAC: "02:11:22:33:44:66"},
							},
						},
					},
				},
				"ge-0/0/2": {
					Name: "ge-0/0/2",
					Units: map[int]*config.InterfaceUnit{
						100: {
							Number:      100,
							VlanID:      100,
							InnerVlanID: 200,
							StaticNeighbors: []config.StaticNeighborEntry{
								{Family: "inet", IP: "192.0.2.99", MAC: "02:aa:bb:cc:dd:ee"},
							},
						},
					},
				},
				"ge-0/0/3": {
					Name: "ge-0/0/3",
					Units: map[int]*config.InterfaceUnit{
						50: {
							Number: 50,
							VlanID: 50,
							StaticNeighbors: []config.StaticNeighborEntry{
								{Family: "inet", IP: "192.0.2.50", MAC: "02:50:50:50:50:50"},
							},
						},
					},
				},
				// Missing single-tag VLAN child (no snapshot row, no ge-0-0-4.80 link,
				// but parent ge-0-0-4 exists): must NOT fall back to untagged parent 14.
				"ge-0/0/4": {
					Name: "ge-0/0/4",
					Units: map[int]*config.InterfaceUnit{
						80: {
							Number: 80,
							VlanID: 80,
							StaticNeighbors: []config.StaticNeighborEntry{
								{Family: "inet", IP: "192.0.2.80", MAC: "02:80:80:80:80:80"},
							},
						},
					},
				},
				"lt-0/0/0": {
					Name: "lt-0/0/0",
					Units: map[int]*config.InterfaceUnit{
						1: {
							Number: 1,
							StaticNeighbors: []config.StaticNeighborEntry{
								{Family: "inet", IP: "192.0.2.101", MAC: "02:01:01:01:01:01"},
							},
						},
					},
				},
				"irb": {
					Name: "irb",
					Units: map[int]*config.InterfaceUnit{
						10: {
							Number: 10,
							StaticNeighbors: []config.StaticNeighborEntry{
								{Family: "inet", IP: "192.0.2.10", MAC: "02:10:10:10:10:10"},
							},
						},
					},
				},
			},
		},
	}

	m := New()

	// 1. Initial reconcile installs ONLY ge-0/0/1.0 (ifindex 11) and skips
	// QinQ LogicalOnly, bondless RETH LogicalOnly, missing single-tag VLAN, lt-*, and virtual IRB.
	m.reconcileConfiguredStaticKernelNeighbors(cfg, ifaces)
	if len(sets) != 2 || len(dels) != 0 {
		t.Fatalf("initial reconcile: sets=%d dels=%d, want 2/0 (sets=%+v)", len(sets), len(dels), sets)
	}
	for _, n := range sets {
		if n.LinkIndex != 11 {
			t.Fatalf("NeighSet LinkIndex = %d, want 11 (leaked onto synthetic/parent link)", n.LinkIndex)
		}
		if n.State != netlink.NUD_PERMANENT {
			t.Fatalf("NeighSet State = %d, want NUD_PERMANENT (%d)", n.State, netlink.NUD_PERMANENT)
		}
	}

	// 2. Idempotent second reconcile issues zero additional netlink calls.
	m.reconcileConfiguredStaticKernelNeighbors(cfg, ifaces)
	if len(sets) != 2 || len(dels) != 0 {
		t.Fatalf("idempotent reconcile: sets=%d dels=%d, want 2/0", len(sets), len(dels))
	}

	// 3. Transient NeighSet failure on MAC update must preserve previous tracking
	// so a subsequent retry succeeds and a removal does not leak the old entry.
	setErr = errors.New("transient netlink busy")
	cfg.Interfaces.Interfaces["ge-0/0/1"].Units[0].StaticNeighbors = []config.StaticNeighborEntry{
		{Family: "inet", IP: "192.0.2.9", MAC: "02:11:22:33:44:99"},
	}
	m.reconcileConfiguredStaticKernelNeighbors(cfg, ifaces)
	if len(dels) != 1 || !dels[0].IP.Equal(net.ParseIP("2001:db8::9")) {
		t.Fatalf("after removing v6 static entry: dels=%+v, want [2001:db8::9]", dels)
	}
	if prev, ok := m.staticKernelNeighbors[staticKernelNeighborKey{ifindex: 11, ip: "192.0.2.9"}]; !ok || prev.mac.String() != "02:11:22:33:44:55" {
		t.Fatalf("failed MAC-update NeighSet must retain previous tracked MAC, got ok=%v prev=%+v", ok, prev)
	}

	// Retry MAC update once error clears -> succeeds.
	setErr = nil
	m.reconcileConfiguredStaticKernelNeighbors(cfg, ifaces)
	if len(sets) != 4 || sets[3].HardwareAddr.String() != "02:11:22:33:44:99" {
		t.Fatalf("retry MAC update: sets=%d last=%+v, want 4 / 02:11:22:33:44:99", len(sets), sets[len(sets)-1])
	}

	// 4. Transient NeighDel failure on disable must retain tracking and retry until deleted.
	delErr = unix.EBUSY
	cfg.Interfaces.Interfaces["ge-0/0/1"].Units[0].Disable = true
	m.reconcileConfiguredStaticKernelNeighbors(cfg, ifaces)
	if len(dels) != 2 || !dels[1].IP.Equal(net.ParseIP("192.0.2.9")) {
		t.Fatalf("failed NeighDel attempt: dels=%+v", dels)
	}
	if _, stillTracked := m.staticKernelNeighbors[staticKernelNeighborKey{ifindex: 11, ip: "192.0.2.9"}]; !stillTracked {
		t.Fatal("failed non-ENOENT/ESRCH NeighDel dropped tracking instead of retrying on next reconcile")
	}

	// Next reconcile retries NeighDel and clears tracking once it succeeds.
	delErr = nil
	m.reconcileConfiguredStaticKernelNeighbors(cfg, ifaces)
	if len(dels) != 3 || !dels[2].IP.Equal(net.ParseIP("192.0.2.9")) {
		t.Fatalf("retry NeighDel after EBUSY: dels=%+v, want 3rd del for 192.0.2.9", dels)
	}
	if len(m.staticKernelNeighbors) != 0 {
		t.Fatalf("staticKernelNeighbors not empty after successful retry delete: %+v", m.staticKernelNeighbors)
	}
}
