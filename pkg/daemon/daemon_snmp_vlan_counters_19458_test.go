package daemon

import (
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/vishvananda/netlink"

	"github.com/psaab/xpf/pkg/dataplane"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	"github.com/psaab/xpf/pkg/snmp"
)

func sampleUserspaceSNMPLinks19458() []netlink.Link {
	mkStats := func(rxBytes, txBytes, rxPkts, txPkts uint64) *netlink.LinkStatistics {
		return &netlink.LinkStatistics{
			RxBytes: rxBytes, TxBytes: txBytes,
			RxPackets: rxPkts, TxPackets: txPkts,
		}
	}
	return []netlink.Link{
		&netlink.Device{LinkAttrs: netlink.LinkAttrs{
			Index: 1, Name: "lo", MTU: 65536, Flags: net.FlagUp, OperState: netlink.OperUnknown,
			Statistics: mkStats(100, 100, 1, 1),
		}},
		&netlink.Device{LinkAttrs: netlink.LinkAttrs{
			Index: 2, Name: "fxp0", MTU: 1500, Flags: net.FlagUp, OperState: netlink.OperUp,
			Statistics: mkStats(2000, 2100, 20, 21),
		}},
		&netlink.Vlan{LinkAttrs: netlink.LinkAttrs{
			Index: 20, ParentIndex: 2, Name: "fxp0.100", MTU: 1500, Flags: net.FlagUp, OperState: netlink.OperUp,
			Statistics: mkStats(2500, 2600, 25, 26),
		}, VlanId: 100},
		&netlink.Device{LinkAttrs: netlink.LinkAttrs{
			Index: 4, Name: "ge-0-0-0", MTU: 1500, Flags: net.FlagUp, OperState: netlink.OperUp,
			Statistics: mkStats(4000, 4100, 40, 41),
		}},
		&netlink.IPVlan{LinkAttrs: netlink.LinkAttrs{
			Index: 14, ParentIndex: 4, Name: "fab0", MTU: 1500, Flags: net.FlagUp, OperState: netlink.OperUp,
			Statistics: mkStats(44, 45, 1, 1),
		}},
		&netlink.Device{LinkAttrs: netlink.LinkAttrs{
			Index: 5, Name: "ge-0-0-2", MTU: 1500, Flags: net.FlagUp, OperState: netlink.OperUp,
			Statistics: mkStats(500000, 600000, 5000, 6000),
		}},
		// Unit-0 collapsed onto its physical parent (Ifindex == ParentIfindex == 6).
		&netlink.Device{LinkAttrs: netlink.LinkAttrs{
			Index: 6, Name: "ge-0-0-1", MTU: 1500, Flags: net.FlagUp, OperState: netlink.OperUp,
			Statistics: mkStats(60000, 61000, 600, 610),
		}},
		&netlink.Vlan{LinkAttrs: netlink.LinkAttrs{
			Index: 10, ParentIndex: 5, Name: "ge-0-0-2.80", MTU: 1500, Flags: net.FlagUp, OperState: netlink.OperUp,
			Statistics: mkStats(128, 64, 2, 1),
		}, VlanId: 80},
		// Unconfigured/disabled sibling VLAN on the AF_XDP-bound parent.
		&netlink.Vlan{LinkAttrs: netlink.LinkAttrs{
			Index: 11, ParentIndex: 5, Name: "ge-0-0-2.90", MTU: 1500, Flags: net.FlagUp, OperState: netlink.OperUp,
			Statistics: mkStats(64, 64, 1, 1),
		}, VlanId: 90},
		// QinQ stacked VLAN over ge-0-0-2.80 -> parent chain resolves to AF_XDP parent 5.
		&netlink.Vlan{LinkAttrs: netlink.LinkAttrs{
			Index: 12, ParentIndex: 10, Name: "ge-0-0-2.80.200", MTU: 1500, Flags: net.FlagUp, OperState: netlink.OperUp,
			Statistics: mkStats(32, 32, 1, 1),
		}, VlanId: 200},
		// MACVLAN child on the AF_XDP-bound parent.
		&netlink.Macvlan{LinkAttrs: netlink.LinkAttrs{
			Index: 13, ParentIndex: 5, Name: "macv0", MTU: 1500, Flags: net.FlagUp, OperState: netlink.OperUp,
			Statistics: mkStats(16, 16, 1, 1),
		}},
		// Snapshot-recorded distinct-parent child whose netlink type/ParentIndex
		// cannot match the stacked L2 check — pins the ChildParentByIfindex arm.
		&netlink.GenericLink{LinkType: "dummy", LinkAttrs: netlink.LinkAttrs{
			Index: 15, ParentIndex: 0, Name: "snap-child0", MTU: 1500, Flags: net.FlagUp, OperState: netlink.OperUp,
			Statistics: mkStats(150, 160, 2, 2),
		}},
		// Negative control: snapshot-recorded distinct-parent child whose parent
		// (idx 2 = fxp0) is NOT AF_XDP-bound -> keeps kernel stats.
		&netlink.GenericLink{LinkType: "dummy", LinkAttrs: netlink.LinkAttrs{
			Index: 16, ParentIndex: 0, Name: "snap-child-unbound", MTU: 1500, Flags: net.FlagUp, OperState: netlink.OperUp,
			Statistics: mkStats(1600, 1700, 16, 17),
		}},
		// GRE tunnel referencing parent ifindex 5: NOT an L2 child, keeps kernel stats.
		&netlink.Gretun{LinkAttrs: netlink.LinkAttrs{
			Index: 30, ParentIndex: 5, Name: "gr-0-0-0", MTU: 1476, Flags: net.FlagUp, OperState: netlink.OperUp,
			Statistics: mkStats(3000, 3100, 30, 31),
		}},
		&netlink.Vrf{LinkAttrs: netlink.LinkAttrs{
			Index: 31, Name: "vrf-mgmt", MTU: 65536, Flags: net.FlagUp, OperState: netlink.OperUp,
			Statistics: mkStats(310, 320, 3, 4),
		}, Table: 999},
	}
}

// #19458: under userspace AF_XDP, Daemon.buildSNMPIfData marks logical children
// of AF_XDP-bound physical parents (VLAN, QinQ, IPVLAN/fab, MACVLAN, and
// snapshot-recorded distinct-parent children) as CountersUnavailable so SNMP
// fails closed instead of serving near-zero kernel slow-path counters, while
// physical parents, collapsed unit-0 rows, synthesized reth rows, non-AF_XDP
// VLANs (fxp0.100), unbound-parent snapshot children, tunnels, loopback, and
// VRF rows continue serving counters.
func TestBuildSNMPIfDataUserspaceVLANChildrenFailClosed19458(t *testing.T) {
	prevLister, prevSpeed := snmpLinkLister, snmpLinkSpeedReader
	t.Cleanup(func() {
		snmpLinkLister, snmpLinkSpeedReader = prevLister, prevSpeed
	})
	snmpLinkLister = func() ([]netlink.Link, error) {
		return sampleUserspaceSNMPLinks19458(), nil
	}
	snmpLinkSpeedReader = func([]netlink.Link) map[int]uint32 {
		return map[int]uint32{2: 1000, 4: 10000, 5: 10000, 6: 10000, 10: 10000, 20: 1000}
	}

	store := newConfigStore(t, filepath.Join(t.TempDir(), "config.db"))
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	sets := "set chassis cluster cluster-id 1\n" +
		"set chassis cluster authentication-key test-cluster-psk-19458\n" +
		"set chassis cluster control-interface em0\n" +
		"set chassis cluster peer-address 10.99.0.2\n" +
		"set interfaces em0 unit 0 family inet address 10.99.0.1/24\n" +
		"set chassis cluster reth-count 1\n" +
		"set chassis cluster redundancy-group 1 node 0 priority 200\n" +
		"set chassis cluster redundancy-group 1 node 1 priority 100\n" +
		"set interfaces ge-0/0/2 gigether-options redundant-parent reth0\n" +
		"set interfaces reth0 redundant-ether-options redundancy-group 1\n"
	if _, err := store.LoadSet(sets); err != nil {
		t.Fatalf("LoadSet: %v", err)
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}

	mgr := dpuserspace.New()
	mgr.SeedInterfaceCountersStateForTest(
		&dpuserspace.ProcessStatus{
			PID:      5555,
			Bindings: []dpuserspace.BindingStatus{{Ifindex: 5}},
		},
		&dpuserspace.ConfigSnapshot{
			Interfaces: []dpuserspace.InterfaceSnapshot{
				{Name: "ge-0/0/1.0", LinuxName: "ge-0-0-1", Ifindex: 6, ParentIfindex: 6, Zone: "trust", IsUnit: true},
				{Name: "reth0.80", LinuxName: "ge-0-0-2.80", ParentLinuxName: "ge-0-0-2", Ifindex: 10, ParentIfindex: 5, VLANID: 80, Zone: "wan", IsUnit: true},
				{Name: "ge-0/0/2.15", LinuxName: "snap-child0", ParentLinuxName: "ge-0-0-2", Ifindex: 15, ParentIfindex: 5, Zone: "wan", IsUnit: true},
				{Name: "fxp0.16", LinuxName: "snap-child-unbound", ParentLinuxName: "fxp0", Ifindex: 16, ParentIfindex: 2, IsUnit: true},
				{Name: "fxp0.100", LinuxName: "fxp0.100", ParentLinuxName: "fxp0", Ifindex: 20, ParentIfindex: 2, VLANID: 100, IsUnit: true},
			},
			Fabrics: []dpuserspace.FabricSnapshot{
				{Name: "fab0", ParentInterface: "ge-0/0/0", ParentLinuxName: "ge-0-0-0", ParentIfindex: 4, OverlayLinux: "fab0", OverlayIfindex: 14},
			},
		},
	)

	d := &Daemon{store: store}
	d.setDataplane(dpuserspace.NewLegacyDataPlaneAdapter(mgr))
	tracker := newLastChangeTracker(time.Now().Add(-time.Second))

	rows := d.buildSNMPIfData(tracker)
	byName := make(map[string]snmp.IfData, len(rows))
	for _, r := range rows {
		byName[r.IfDescr] = r
	}

	// Suppressed logical child rows on AF_XDP-bound parents (including snap-child0
	// which exercises the ChildParentByIfindex arm independently of link.Type()).
	for _, name := range []string{"ge-0-0-2.80", "ge-0-0-2.90", "ge-0-0-2.80.200", "macv0", "fab0", "snap-child0"} {
		row, ok := byName[name]
		if !ok {
			t.Fatalf("missing expected row %q", name)
		}
		if !row.CountersUnavailable {
			t.Errorf("%s: CountersUnavailable = false, want true", name)
		}
		if row.HCInOctets != 0 || row.HCOutOctets != 0 || row.InOctets != 0 || row.OutOctets != 0 || row.HCInUcastPkts != 0 || row.HCOutUcastPkts != 0 {
			t.Errorf("%s: kernel counters leaked despite CountersUnavailable=true: %+v", name, row)
		}
		if row.OperStatus != 1 || row.AdminStatus != 1 || row.IfMtu != 1500 {
			t.Errorf("%s: identity/status metadata damaged: %+v", name, row)
		}
	}
	if byName["ge-0-0-2.80"].IfHighSpeed != 10000 {
		t.Errorf("ge-0-0-2.80 IfHighSpeed = %d, want 10000", byName["ge-0-0-2.80"].IfHighSpeed)
	}

	// Unaffected rows: physical parents, collapsed unit-0 (ge-0-0-1), synthesized
	// reth0, non-AF_XDP VLAN fxp0.100, unbound-parent snapshot child, mgmt fxp0,
	// loopback, GRE tunnel, and VRF.
	wantCounters := map[string]struct {
		inBytes, outBytes uint64
	}{
		"lo":                 {100, 100},
		"fxp0":               {2000, 2100},
		"fxp0.100":           {2500, 2600},
		"ge-0-0-0":           {4000, 4100},
		"ge-0-0-1":           {60000, 61000},
		"ge-0-0-2":           {500000, 600000},
		"reth0":              {500000, 600000},
		"snap-child-unbound": {1600, 1700},
		"gr-0-0-0":           {3000, 3100},
		"vrf-mgmt":           {310, 320},
	}
	for name, want := range wantCounters {
		row, ok := byName[name]
		if !ok {
			t.Fatalf("missing expected unaffected row %q", name)
		}
		if row.CountersUnavailable {
			t.Errorf("%s: CountersUnavailable = true, want false", name)
		}
		if row.HCInOctets != want.inBytes || row.HCOutOctets != want.outBytes {
			t.Errorf("%s: HCInOctets/HCOutOctets = %d/%d, want %d/%d",
				name, row.HCInOctets, row.HCOutOctets, want.inBytes, want.outBytes)
		}
	}
}

// #19458 control: non-userspace dataplanes (real eBPF dataplane.Manager and
// mock runtime) and --no-dataplane (nil dataplane) never suppress VLAN
// sub-interface counters.
func TestBuildSNMPIfDataNonUserspaceAndNoDataplaneUnaffected19458(t *testing.T) {
	prevLister, prevSpeed := snmpLinkLister, snmpLinkSpeedReader
	t.Cleanup(func() {
		snmpLinkLister, snmpLinkSpeedReader = prevLister, prevSpeed
	})
	snmpLinkLister = func() ([]netlink.Link, error) {
		return sampleUserspaceSNMPLinks19458(), nil
	}
	snmpLinkSpeedReader = func([]netlink.Link) map[int]uint32 { return nil }

	for _, tc := range []struct {
		name string
		init func(*Daemon)
	}{
		{"nil dataplane", func(*Daemon) {}},
		{"eBPF dataplane.Manager", func(d *Daemon) { d.setDataplane(dataplane.New()) }},
		{"non-userspace mock dataplane", func(d *Daemon) { d.setDataplane(&runtimeOnlyApplyTestDP{}) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := &Daemon{}
			tc.init(d)
			rows := d.buildSNMPIfData(newLastChangeTracker(time.Now().Add(-time.Second)))
			found := false
			for _, r := range rows {
				if r.CountersUnavailable {
					t.Errorf("%s: row %q unexpectedly marked CountersUnavailable", tc.name, r.IfDescr)
				}
				if r.IfDescr == "ge-0-0-2.80" {
					found = true
					if r.HCInOctets != 128 || r.HCOutOctets != 64 {
						t.Errorf("%s: ge-0-0-2.80 counters = %d/%d, want 128/64", tc.name, r.HCInOctets, r.HCOutOctets)
					}
				}
			}
			if !found {
				t.Fatalf("%s: ge-0-0-2.80 row missing", tc.name)
			}
		})
	}
}

// #19458: a cyclic ParentIndex chain in synthetic/corrupt netlink data must
// terminate boundedly and return false instead of looping forever.
func TestSNMPLinkCountersUnavailableCycleSafe19458(t *testing.T) {
	a := &netlink.Vlan{LinkAttrs: netlink.LinkAttrs{Index: 10, ParentIndex: 11, Name: "a"}}
	b := &netlink.Vlan{LinkAttrs: netlink.LinkAttrs{Index: 11, ParentIndex: 10, Name: "b"}}
	byIndex := map[int]netlink.Link{10: a, 11: b}
	scope := dpuserspace.BindingIfindexScope{
		BoundParents: map[int]struct{}{5: {}},
	}
	if snmpLinkCountersUnavailable(a, byIndex, scope) {
		t.Fatal("cyclic VLAN chain unexpectedly matched bound parent 5")
	}
}
