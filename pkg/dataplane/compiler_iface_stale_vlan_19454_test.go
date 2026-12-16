package dataplane

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/networkd"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func mustParseMAC19454(t *testing.T, s string) net.HardwareAddr {
	t.Helper()
	mac, err := net.ParseMAC(s)
	if err != nil {
		t.Fatalf("parse MAC %q: %v", s, err)
	}
	return mac
}

func newTestCompileResult19454(links []netlink.Link, ifaces []net.Interface) *CompileResult {
	r := &CompileResult{
		ifCache:    make(map[string]*net.Interface, len(ifaces)),
		linkCache:  make(map[string]netlink.Link, len(links)),
		linkIdxMap: make(map[int]netlink.Link, len(links)),
	}
	for i := range ifaces {
		cp := ifaces[i]
		r.ifCache[cp.Name] = &cp
	}
	for _, l := range links {
		r.linkCache[l.Attrs().Name] = l
		r.linkIdxMap[l.Attrs().Index] = l
	}
	return r
}

func makeVLANLink19454(index int, name string, parentIdx, vid int, mac net.HardwareAddr) *netlink.Vlan {
	return &netlink.Vlan{
		LinkAttrs: netlink.LinkAttrs{
			Index:        index,
			Name:         name,
			ParentIndex:  parentIdx,
			NetNsID:      netnsIDLocal,
			HardwareAddr: mac,
		},
		VlanId:       vid,
		VlanProtocol: netlink.VLAN_PROTOCOL_8021Q,
	}
}

func makeDeviceLink19454(index int, name string, mac net.HardwareAddr) *netlink.Device {
	return &netlink.Device{
		LinkAttrs: netlink.LinkAttrs{
			Index:        index,
			Name:         name,
			NetNsID:      netnsIDLocal,
			HardwareAddr: mac,
		},
	}
}

// TestStripUnmanagedInterfacesDeletesStaleVLANUnit19454 verifies that deleting
// a tagged unit, changing its vlan-id, removing vlan-tagging, or deleting a
// VLAN with VLAN_PROTOCOL_UNKNOWN (kernel default when IFLA_VLAN_PROTOCOL is
// omitted) LinkDels the stale 802.1Q child, evicts CompileResult caches, and
// preserves the parent and surviving VLANs (#19454).
//
// RED-on-revert: reverting the stale VLAN deletion in stripUnmanagedInterfaces
// restores the blanket dotted-parent skip, leaving deleted empty and failing
// every subtest.
func TestStripUnmanagedInterfacesDeletesStaleVLANUnit19454(t *testing.T) {
	mac := mustParseMAC19454(t, "52:54:00:19:45:01")
	parent := makeDeviceLink19454(100, "ge-0-0-1", mac)
	vlan100 := makeVLANLink19454(101, "ge-0-0-1.100", 100, 100, mac)
	vlan200 := makeVLANLink19454(102, "ge-0-0-1.200", 100, 200, mac)
	// Kernel omits IFLA_VLAN_PROTOCOL on default 802.1Q links in older netlink
	// responses, leaving VlanProtocol == VLAN_PROTOCOL_UNKNOWN (0).
	vlan200.VlanProtocol = netlink.VLAN_PROTOCOL_UNKNOWN

	ifaces := []net.Interface{
		{Index: 100, Name: "ge-0-0-1", HardwareAddr: mac},
		{Index: 101, Name: "ge-0-0-1.100", HardwareAddr: mac},
		{Index: 102, Name: "ge-0-0-1.200", HardwareAddr: mac},
	}
	links := []netlink.Link{parent, vlan100, vlan200}

	cases := []struct {
		name            string
		cfg             *config.Config
		wantDeleted     []string
		wantDeletedIdx  []int
		wantManagedKeep []string
	}{
		{
			name: "delete_unit_100_keep_unit_200",
			cfg: &config.Config{
				Interfaces: config.InterfacesConfig{
					Interfaces: map[string]*config.InterfaceConfig{
						"ge-0/0/1": {
							Name:        "ge-0/0/1",
							VlanTagging: true,
							Units: map[int]*config.InterfaceUnit{
								200: {Number: 200, VlanID: 200, Addresses: []string{"10.2.0.1/24"}},
							},
						},
					},
				},
			},
			wantDeleted:     []string{"ge-0-0-1.100"},
			wantDeletedIdx:  []int{101},
			wantManagedKeep: []string{"ge-0-0-1", "ge-0-0-1.200"},
		},
		{
			name: "change_vlan_id_100_to_200",
			cfg: &config.Config{
				Interfaces: config.InterfacesConfig{
					Interfaces: map[string]*config.InterfaceConfig{
						"ge-0/0/1": {
							Name:        "ge-0/0/1",
							VlanTagging: true,
							Units: map[int]*config.InterfaceUnit{
								10: {Number: 10, VlanID: 200, Addresses: []string{"10.1.0.1/24"}},
							},
						},
					},
				},
			},
			wantDeleted:     []string{"ge-0-0-1.100"},
			wantDeletedIdx:  []int{101},
			wantManagedKeep: []string{"ge-0-0-1", "ge-0-0-1.200"},
		},
		{
			name: "remove_vlan_tagging_keep_untagged_parent_including_unknown_proto",
			cfg: &config.Config{
				Interfaces: config.InterfacesConfig{
					Interfaces: map[string]*config.InterfaceConfig{
						"ge-0/0/1": {
							Name: "ge-0/0/1",
							Units: map[int]*config.InterfaceUnit{
								0: {Number: 0, Addresses: []string{"10.0.0.1/24"}},
							},
						},
					},
				},
			},
			wantDeleted:     []string{"ge-0-0-1.100", "ge-0-0-1.200"},
			wantDeletedIdx:  []int{101, 102},
			wantManagedKeep: []string{"ge-0-0-1"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			oldLister, oldDelete := interfaceLister, linkDelete
			t.Cleanup(func() { interfaceLister, linkDelete = oldLister, oldDelete })

			interfaceLister = func() ([]net.Interface, error) { return ifaces, nil }
			var deleted []string
			linkDelete = func(link netlink.Link) error {
				deleted = append(deleted, link.Attrs().Name)
				return nil
			}

			result := newTestCompileResult19454(links, ifaces)
			seen := make(map[string]bool)
			buildInterfaceNetworkdModels(tc.cfg, result, seen)
			stripUnmanagedInterfaces(tc.cfg, result, seen, networkd.ExternalMatchSet{})

			if len(deleted) != len(tc.wantDeleted) {
				t.Fatalf("deleted = %v, want %v", deleted, tc.wantDeleted)
			}
			for i, want := range tc.wantDeleted {
				if deleted[i] != want {
					t.Fatalf("deleted[%d] = %q, want %q (all=%v)", i, deleted[i], want, deleted)
				}
				if _, ok := result.linkCache[want]; ok {
					t.Errorf("linkCache still contains deleted VLAN %q", want)
				}
				if _, ok := result.ifCache[want]; ok {
					t.Errorf("ifCache still contains deleted VLAN %q", want)
				}
			}
			for _, idx := range tc.wantDeletedIdx {
				if _, ok := result.linkIdxMap[idx]; ok {
					t.Errorf("linkIdxMap still contains deleted VLAN index %d", idx)
				}
			}
			if !result.HostMutated() {
				t.Fatal("expected HostMutated() == true after deleting stale VLAN")
			}

			managedNames := make(map[string]bool)
			for _, mi := range result.ManagedInterfaces {
				if mi.Unmanaged || mi.Disable {
					t.Fatalf("unexpected Unmanaged/Disable entry %+v after clean VLAN LinkDel", mi)
				}
				managedNames[mi.Name] = true
			}
			for _, keep := range tc.wantManagedKeep {
				if !managedNames[keep] {
					t.Errorf("expected %q in ManagedInterfaces, got %+v", keep, result.ManagedInterfaces)
				}
			}
			for _, del := range tc.wantDeleted {
				if managedNames[del] {
					t.Errorf("deleted stale VLAN %q must not remain in ManagedInterfaces", del)
				}
			}
		})
	}
}

// TestStripUnmanagedInterfacesDeletesStaleRETHAndLAGVLAN19454 verifies that
// stale VLAN children of RETH physical members and configured LAG/bond parents
// are deleted while surviving (including disabled #19478) units remain intact.
func TestStripUnmanagedInterfacesDeletesStaleRETHAndLAGVLAN19454(t *testing.T) {
	rethMAC := mustParseMAC19454(t, "52:54:00:19:45:02")
	lagMAC := mustParseMAC19454(t, "52:54:00:19:45:03")

	rethParent := makeDeviceLink19454(200, "ge-0-0-2", rethMAC)
	reth50 := makeVLANLink19454(201, "ge-0-0-2.50", 200, 50, rethMAC)
	reth80 := makeVLANLink19454(202, "ge-0-0-2.80", 200, 80, rethMAC)

	lagParent := &netlink.Bond{LinkAttrs: netlink.LinkAttrs{
		Index:        300,
		Name:         "ae0",
		NetNsID:      netnsIDLocal,
		HardwareAddr: lagMAC,
	}}
	lag100 := makeVLANLink19454(301, "ae0.100", 300, 100, lagMAC)
	lag200 := makeVLANLink19454(302, "ae0.200", 300, 200, lagMAC)

	ifaces := []net.Interface{
		{Index: 200, Name: "ge-0-0-2", HardwareAddr: rethMAC},
		{Index: 201, Name: "ge-0-0-2.50", HardwareAddr: rethMAC},
		{Index: 202, Name: "ge-0-0-2.80", HardwareAddr: rethMAC},
		{Index: 300, Name: "ae0", HardwareAddr: lagMAC},
		{Index: 301, Name: "ae0.100", HardwareAddr: lagMAC},
		{Index: 302, Name: "ae0.200", HardwareAddr: lagMAC},
	}
	links := []netlink.Link{rethParent, reth50, reth80, lagParent, lag100, lag200}

	cfg := &config.Config{
		Chassis: config.ChassisConfig{
			Cluster: &config.ClusterConfig{ClusterID: 1, NodeID: 0},
		},
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"ge-0/0/2": {
					Name:            "ge-0/0/2",
					RedundantParent: "reth0",
				},
				"reth0": {
					Name:            "reth0",
					RedundancyGroup: 1,
					VlanTagging:     true,
					Units: map[int]*config.InterfaceUnit{
						// #19478: disabled configured unit must remain in seen
						// (not deleted), while deleted unit 80 is removed.
						50: {Number: 50, VlanID: 50, Disable: true, Addresses: []string{"172.16.50.6/24"}},
					},
				},
				"ae0": {
					Name:        "ae0",
					VlanTagging: true,
					Units: map[int]*config.InterfaceUnit{
						200: {Number: 200, VlanID: 200, Addresses: []string{"10.200.0.1/24"}},
					},
				},
			},
		},
	}

	oldLister, oldDelete := interfaceLister, linkDelete
	t.Cleanup(func() { interfaceLister, linkDelete = oldLister, oldDelete })

	interfaceLister = func() ([]net.Interface, error) { return ifaces, nil }
	deleted := make(map[string]bool)
	linkDelete = func(link netlink.Link) error {
		deleted[link.Attrs().Name] = true
		return nil
	}

	result := newTestCompileResult19454(links, ifaces)
	seen := make(map[string]bool)
	buildInterfaceNetworkdModels(cfg, result, seen)
	stripUnmanagedInterfaces(cfg, result, seen, networkd.ExternalMatchSet{})

	if !deleted["ge-0-0-2.80"] {
		t.Fatalf("expected stale RETH VLAN ge-0-0-2.80 to be deleted; deleted=%v", deleted)
	}
	if !deleted["ae0.100"] {
		t.Fatalf("expected stale LAG VLAN ae0.100 to be deleted; deleted=%v", deleted)
	}
	for _, keep := range []string{"ge-0-0-2", "ge-0-0-2.50", "ae0", "ae0.200"} {
		if deleted[keep] {
			t.Fatalf("must not delete %q; deleted=%v", keep, deleted)
		}
	}
}

// TestStripUnmanagedInterfacesFullParentDeletionAndDeviceMapModes19454 verifies
// full parent+unit deletion across all three ownership modes:
//   - standard non-device-map mode deletes stale VLAN on removed parent, while
//     sparing VLANs on externally-managed unconfigured parents;
//   - device-map manage-down mode deletes stale VLAN on removed parent;
//   - device-map leave-alone mode deletes stale VLAN on configured or mapped
//     parents (unless externally managed) while keeping unmapped host NICs and
//     their VLANs invisible with zero netlink syscalls.
func TestStripUnmanagedInterfacesFullParentDeletionAndDeviceMapModes19454(t *testing.T) {
	mappedMAC := mustParseMAC19454(t, "52:54:00:19:45:10")
	unmappedMAC := mustParseMAC19454(t, "52:54:00:19:45:11")
	extMAC := mustParseMAC19454(t, "52:54:00:19:45:12")

	mappedParent := makeDeviceLink19454(400, "ge-0-0-1", mappedMAC)
	mappedStale := makeVLANLink19454(401, "ge-0-0-1.100", 400, 100, mappedMAC)
	unmappedParent := makeDeviceLink19454(410, "eno9", unmappedMAC)
	unmappedVLAN := makeVLANLink19454(411, "eno9.50", 410, 50, unmappedMAC)
	extParent := makeDeviceLink19454(420, "eno1", extMAC)
	extVLAN := makeVLANLink19454(421, "eno1.500", 420, 500, extMAC)

	links := []netlink.Link{mappedParent, mappedStale, unmappedParent, unmappedVLAN, extParent, extVLAN}

	dmLeaveAlone := &config.DeviceMapConfig{
		UnmappedPolicy: config.DeviceMapPolicyLeaveAlone,
		Entries: []config.DeviceMapEntry{
			{LogicalName: "ge-0/0/1", PCIAddr: "0000:01:00.0"},
		},
	}
	dmManageDown := &config.DeviceMapConfig{
		UnmappedPolicy: config.DeviceMapPolicyManageDown,
		Entries: []config.DeviceMapEntry{
			{LogicalName: "ge-0/0/1", PCIAddr: "0000:01:00.0"},
		},
	}

	t.Run("standard_non_devicemap_full_parent_delete_spares_external_parent", func(t *testing.T) {
		oldLister, oldDelete := interfaceLister, linkDelete
		t.Cleanup(func() { interfaceLister, linkDelete = oldLister, oldDelete })

		extDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(extDir, "20-eno1.network"),
			[]byte("[Match]\nName=eno1\nType=ether\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		external := networkd.FindExternallyManaged(extDir)

		// Pass only the VLAN children in allIfaces (parent links remain in
		// linkIdxMap) so the unit test never issues real netlink AddrList /
		// LinkSetDown against an unconfigured physical parent.
		subIfaces := []net.Interface{
			{Index: 401, Name: "ge-0-0-1.100", HardwareAddr: mappedMAC},
			{Index: 421, Name: "eno1.500", HardwareAddr: extMAC},
		}
		interfaceLister = func() ([]net.Interface, error) { return subIfaces, nil }
		var deleted []string
		linkDelete = func(link netlink.Link) error {
			deleted = append(deleted, link.Attrs().Name)
			return nil
		}

		result := newTestCompileResult19454(links, subIfaces)
		stripUnmanagedInterfaces(&config.Config{}, result, map[string]bool{}, external)

		if len(deleted) != 1 || deleted[0] != "ge-0-0-1.100" {
			t.Fatalf("deleted = %v, want [ge-0-0-1.100] (eno1.500 must be spared)", deleted)
		}
		if len(result.ManagedInterfaces) != 0 {
			t.Fatalf("external parent VLAN must not be marked Unmanaged: %+v", result.ManagedInterfaces)
		}
	})

	t.Run("devicemap_manage_down_full_parent_delete", func(t *testing.T) {
		oldLister, oldDelete := interfaceLister, linkDelete
		t.Cleanup(func() { interfaceLister, linkDelete = oldLister, oldDelete })

		subIfaces := []net.Interface{
			{Index: 401, Name: "ge-0-0-1.100", HardwareAddr: mappedMAC},
			{Index: 411, Name: "eno9.50", HardwareAddr: unmappedMAC},
		}
		interfaceLister = func() ([]net.Interface, error) { return subIfaces, nil }
		var deleted []string
		linkDelete = func(link netlink.Link) error {
			deleted = append(deleted, link.Attrs().Name)
			return nil
		}

		cfg := &config.Config{
			Chassis: config.ChassisConfig{DeviceMap: dmManageDown},
		}
		result := newTestCompileResult19454(links, subIfaces)
		stripUnmanagedInterfaces(cfg, result, map[string]bool{}, networkd.ExternalMatchSet{})

		if len(deleted) != 2 || deleted[0] != "ge-0-0-1.100" || deleted[1] != "eno9.50" {
			t.Fatalf("deleted = %v, want [ge-0-0-1.100 eno9.50] in manage-down mode", deleted)
		}
	})

	t.Run("leave_alone_configured_mapped_parent", func(t *testing.T) {
		oldLister, oldDelete := interfaceLister, linkDelete
		t.Cleanup(func() { interfaceLister, linkDelete = oldLister, oldDelete })

		ifaces := []net.Interface{
			{Index: 400, Name: "ge-0-0-1", HardwareAddr: mappedMAC},
			{Index: 401, Name: "ge-0-0-1.100", HardwareAddr: mappedMAC},
			{Index: 410, Name: "eno9", HardwareAddr: unmappedMAC},
			{Index: 411, Name: "eno9.50", HardwareAddr: unmappedMAC},
		}
		interfaceLister = func() ([]net.Interface, error) { return ifaces, nil }
		var deleted []string
		linkDelete = func(link netlink.Link) error {
			deleted = append(deleted, link.Attrs().Name)
			return nil
		}

		cfg := &config.Config{
			Chassis: config.ChassisConfig{DeviceMap: dmLeaveAlone},
			Interfaces: config.InterfacesConfig{
				Interfaces: map[string]*config.InterfaceConfig{
					"ge-0/0/1": {Name: "ge-0/0/1", VlanTagging: true},
				},
			},
		}
		result := newTestCompileResult19454(links, ifaces)
		seen := map[string]bool{"ge-0-0-1": true}
		stripUnmanagedInterfaces(cfg, result, seen, networkd.ExternalMatchSet{})

		if len(deleted) != 1 || deleted[0] != "ge-0-0-1.100" {
			t.Fatalf("deleted = %v, want [ge-0-0-1.100]", deleted)
		}
		if len(result.ManagedInterfaces) != 0 {
			t.Fatalf("unexpected ManagedInterfaces entries: %+v", result.ManagedInterfaces)
		}
	})

	t.Run("leave_alone_unconfigured_mapped_parent_cleans_vlan_leaves_unmapped_zero_syscall", func(t *testing.T) {
		oldLister, oldDelete, oldByIdx := interfaceLister, linkDelete, linkByIndexSeam
		t.Cleanup(func() {
			interfaceLister, linkDelete, linkByIndexSeam = oldLister, oldDelete, oldByIdx
		})

		subIfaces := []net.Interface{
			{Index: 401, Name: "ge-0-0-1.100", HardwareAddr: mappedMAC},
			{Index: 410, Name: "eno9", HardwareAddr: unmappedMAC},
			{Index: 411, Name: "eno9.50", HardwareAddr: unmappedMAC},
		}
		interfaceLister = func() ([]net.Interface, error) { return subIfaces, nil }
		var deleted []string
		linkDelete = func(link netlink.Link) error {
			deleted = append(deleted, link.Attrs().Name)
			return nil
		}
		// Leave eno9/eno9.50 out of linkIdxMap and fail the test if any
		// netlink lookup touches them under leave-alone.
		linkByIndexSeam = func(idx int) (netlink.Link, error) {
			t.Fatalf("unexpected netlink LinkByIndex(%d) on unmapped NIC under leave-alone", idx)
			return nil, unix.ENODEV
		}

		cfg := &config.Config{
			Chassis: config.ChassisConfig{DeviceMap: dmLeaveAlone},
		}
		result := newTestCompileResult19454([]netlink.Link{mappedParent, mappedStale}, subIfaces)
		stripUnmanagedInterfaces(cfg, result, map[string]bool{}, networkd.ExternalMatchSet{})

		if len(deleted) != 1 || deleted[0] != "ge-0-0-1.100" {
			t.Fatalf("deleted = %v, want [ge-0-0-1.100]", deleted)
		}
		if len(result.ManagedInterfaces) != 0 {
			t.Fatalf("unmapped NIC/VLAN must remain invisible: %+v", result.ManagedInterfaces)
		}
	})

	t.Run("leave_alone_unconfigured_mapped_parent_externally_managed_spared", func(t *testing.T) {
		oldLister, oldDelete := interfaceLister, linkDelete
		t.Cleanup(func() { interfaceLister, linkDelete = oldLister, oldDelete })

		extDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(extDir, "20-ext-mapped.network"),
			[]byte("[Match]\nName=ge-0-0-1\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		external := networkd.FindExternallyManaged(extDir)

		subIfaces := []net.Interface{
			{Index: 401, Name: "ge-0-0-1.100", HardwareAddr: mappedMAC},
		}
		interfaceLister = func() ([]net.Interface, error) { return subIfaces, nil }
		linkDelete = func(link netlink.Link) error {
			t.Fatalf("must not delete VLAN %q of externally managed unconfigured parent", link.Attrs().Name)
			return nil
		}

		cfg := &config.Config{
			Chassis: config.ChassisConfig{DeviceMap: dmLeaveAlone},
		}
		result := newTestCompileResult19454([]netlink.Link{mappedParent, mappedStale}, subIfaces)
		stripUnmanagedInterfaces(cfg, result, map[string]bool{}, external)

		if len(result.ManagedInterfaces) != 0 {
			t.Fatalf("unexpected ManagedInterfaces entries: %+v", result.ManagedInterfaces)
		}
	})
}

// TestStripUnmanagedInterfacesStaleVLANFallbackOnLinkDelError19454 verifies
// that an EBUSY/transient LinkDel failure flushes non-link-local addresses,
// brings the stale VLAN down, sets HostMutated, and emits Disable:true with
// MACAddress:"" (so networkd.Apply still writes ActivationPolicy=always-down
// with no .link file even beside a parent-MAC-only external rule), while
// ENODEV and LinkNotFoundError exit cleanly with HostMutated==false and cache
// eviction.
func TestStripUnmanagedInterfacesStaleVLANFallbackOnLinkDelError19454(t *testing.T) {
	mac := mustParseMAC19454(t, "52:54:00:19:45:20")
	parent := makeDeviceLink19454(500, "ge-0-0-1", mac)
	stale := makeVLANLink19454(501, "ge-0-0-1.100", 500, 100, mac)

	ifaces := []net.Interface{
		{Index: 500, Name: "ge-0-0-1", HardwareAddr: mac},
		{Index: 501, Name: "ge-0-0-1.100", HardwareAddr: mac},
	}
	links := []netlink.Link{parent, stale}

	t.Run("ebusy_flushes_global_addrs_downs_and_emits_disable_surviving_external_mac", func(t *testing.T) {
		oldLister, oldDelete := interfaceLister, linkDelete
		oldAddrList, oldAddrDel, oldDown := addrListSeam, addrDelSeam, vlanLinkSetDownSeam
		t.Cleanup(func() {
			interfaceLister, linkDelete = oldLister, oldDelete
			addrListSeam, addrDelSeam, vlanLinkSetDownSeam = oldAddrList, oldAddrDel, oldDown
		})

		interfaceLister = func() ([]net.Interface, error) { return ifaces, nil }
		delAttempted := false
		linkDelete = func(link netlink.Link) error {
			delAttempted = true
			return unix.EBUSY
		}

		v4Addr, _ := netlink.ParseAddr("10.1.0.1/24")
		v6Addr, _ := netlink.ParseAddr("2001:db8:1::1/64")
		llAddr, _ := netlink.ParseAddr("fe80::1/64")
		addrListSeam = func(link netlink.Link, family int) ([]netlink.Addr, error) {
			return []netlink.Addr{*v4Addr, *v6Addr, *llAddr}, nil
		}
		var removedAddrs []string
		addrDelSeam = func(link netlink.Link, addr *netlink.Addr) error {
			removedAddrs = append(removedAddrs, addr.IPNet.String())
			return nil
		}
		downed := false
		vlanLinkSetDownSeam = func(link netlink.Link) error {
			if link.Attrs().Name == "ge-0-0-1.100" {
				downed = true
			}
			return nil
		}

		result := newTestCompileResult19454(links, ifaces)
		stripUnmanagedInterfaces(&config.Config{}, result, map[string]bool{"ge-0-0-1": true}, networkd.ExternalMatchSet{})

		if !delAttempted {
			t.Fatal("expected linkDelete attempt on stale VLAN")
		}
		if len(removedAddrs) != 2 || removedAddrs[0] != "10.1.0.1/24" || removedAddrs[1] != "2001:db8:1::1/64" {
			t.Fatalf("removedAddrs = %v, want [10.1.0.1/24 2001:db8:1::1/64] (must skip link-local)", removedAddrs)
		}
		if !downed {
			t.Fatal("expected vlanLinkSetDownSeam to bring down stale VLAN on LinkDel failure")
		}
		if !result.HostMutated() {
			t.Fatal("expected HostMutated() == true after EBUSY fallback stripped/downed VLAN")
		}
		if len(result.ManagedInterfaces) != 1 {
			t.Fatalf("ManagedInterfaces = %+v, want 1 entry", result.ManagedInterfaces)
		}
		got := result.ManagedInterfaces[0]
		if got.Name != "ge-0-0-1.100" || !got.Disable || got.Unmanaged || got.MACAddress != "" {
			t.Fatalf("ManagedInterfaces[0] = %+v, want {Name:ge-0-0-1.100 Disable:true Unmanaged:false MACAddress:\"\"}", got)
		}

		// Verify networkd.Apply renders ActivationPolicy=always-down with no
		// .link file even when a parent-MAC-only external rule exists.
		netDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(netDir, "30-parent-mac.network"),
			[]byte("[Match]\nMACAddress=52:54:00:19:45:20\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		mgr := networkd.NewInDir(netDir)
		_ = mgr.Apply(result.ManagedInterfaces)
		netPath := filepath.Join(netDir, "10-xpf-ge-0-0-1.100.network")
		data, err := os.ReadFile(netPath)
		if err != nil {
			t.Fatalf("expected %s to be written despite external MAC rule: %v", netPath, err)
		}
		if !strings.Contains(string(data), "ActivationPolicy=always-down") {
			t.Fatalf("%s missing ActivationPolicy=always-down:\n%s", netPath, data)
		}
		linkPath := filepath.Join(netDir, "10-xpf-ge-0-0-1.100.link")
		if _, err := os.Stat(linkPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("stale VLAN fallback must not emit a .link file at %s", linkPath)
		}
	})

	t.Run("ebusy_with_list_del_down_errors_still_emits_disable", func(t *testing.T) {
		oldLister, oldDelete := interfaceLister, linkDelete
		oldAddrList, oldDown := addrListSeam, vlanLinkSetDownSeam
		t.Cleanup(func() {
			interfaceLister, linkDelete = oldLister, oldDelete
			addrListSeam, vlanLinkSetDownSeam = oldAddrList, oldDown
		})

		interfaceLister = func() ([]net.Interface, error) { return ifaces, nil }
		linkDelete = func(link netlink.Link) error { return unix.EBUSY }
		addrListSeam = func(link netlink.Link, family int) ([]netlink.Addr, error) {
			return nil, unix.EPERM
		}
		vlanLinkSetDownSeam = func(link netlink.Link) error { return unix.EPERM }

		result := newTestCompileResult19454(links, ifaces)
		stripUnmanagedInterfaces(&config.Config{}, result, map[string]bool{"ge-0-0-1": true}, networkd.ExternalMatchSet{})

		if result.HostMutated() {
			t.Fatal("HostMutated() must be false when every netlink mutation returned an error")
		}
		if len(result.ManagedInterfaces) != 1 || !result.ManagedInterfaces[0].Disable || result.ManagedInterfaces[0].Unmanaged {
			t.Fatalf("ManagedInterfaces = %+v, want Disable:true fallback entry", result.ManagedInterfaces)
		}
	})

	for _, tc := range []struct {
		name string
		err  error
	}{
		{name: "enodev", err: unix.ENODEV},
		{name: "link_not_found_error", err: netlink.LinkNotFoundError{}},
	} {
		t.Run(tc.name+"_treated_as_already_deleted", func(t *testing.T) {
			oldLister, oldDelete := interfaceLister, linkDelete
			oldAddrList, oldDown := addrListSeam, vlanLinkSetDownSeam
			t.Cleanup(func() {
				interfaceLister, linkDelete = oldLister, oldDelete
				addrListSeam, vlanLinkSetDownSeam = oldAddrList, oldDown
			})

			interfaceLister = func() ([]net.Interface, error) { return ifaces, nil }
			linkDelete = func(link netlink.Link) error { return tc.err }
			addrListSeam = func(link netlink.Link, family int) ([]netlink.Addr, error) {
				t.Fatal("must not list addresses when link is already absent")
				return nil, nil
			}
			vlanLinkSetDownSeam = func(link netlink.Link) error {
				t.Fatal("must not down link when link is already absent")
				return nil
			}

			result := newTestCompileResult19454(links, ifaces)
			stripUnmanagedInterfaces(&config.Config{}, result, map[string]bool{"ge-0-0-1": true}, networkd.ExternalMatchSet{})

			if result.HostMutated() {
				t.Fatalf("HostMutated() must be false on %s", tc.name)
			}
			if len(result.ManagedInterfaces) != 0 {
				t.Fatalf("ManagedInterfaces = %+v, want empty on %s", result.ManagedInterfaces, tc.name)
			}
			if _, ok := result.linkCache["ge-0-0-1.100"]; ok {
				t.Fatal("linkCache must evict absent VLAN")
			}
			if _, ok := result.linkIdxMap[501]; ok {
				t.Fatal("linkIdxMap must evict absent VLAN")
			}
			if _, ok := result.ifCache["ge-0-0-1.100"]; ok {
				t.Fatal("ifCache must evict absent VLAN")
			}
		})
	}
}

// TestStripUnmanagedInterfacesPreservesProtectedAndNonXpfDottedLinks19454
// verifies every safety boundary:
//   - Provenance-rejected candidates live on parent ge-0-0-3 whose MAC is NOT
//     matched by 30-parent-mac.network, so returning false from any rejection
//     branch immediately leaks into ManagedInterfaces (RED-on-revert).
//   - Protected parents (fxp*, em*, fab*, LocalFabricMember, FabricMembers,
//     Fabric1Interface, ControlInterface bare/unit with VlanID!=Number,
//     #1922 lifeline, double-dotted child of a protected dotted link) are
//     untouched, while the unsettable System.ManagementInterface field does
//     not silently shield an unprotected parent (#20354).
//   - Lenient-loaded #14574 ensuredVLANIfindexes and outer 802.1Q VLANs with
//     local stacked children (QinQ inner VLAN or IPVLAN) are untouched, while
//     a foreign-ns link with a colliding ParentIndex does NOT block deletion.
//   - Explicit Name= / Name=+MAC / Name=+Type=vlan / Name=+Driver= external
//     rules protect operator VLANs even beside a parent-MAC-only rule, while
//     parent-MAC-only rules never shield a genuine stale xpf VLAN (#12135).
func TestStripUnmanagedInterfacesPreservesProtectedAndNonXpfDottedLinks19454(t *testing.T) {
	macExt := mustParseMAC19454(t, "52:54:00:19:45:30")
	macPlain := mustParseMAC19454(t, "52:54:00:19:45:31")
	macProv := mustParseMAC19454(t, "52:54:00:19:45:32")

	externalDir := t.TempDir()
	extFiles := map[string]string{
		"20-external-vlan.network":        "[Match]\nName=ge-0-0-1.999\n",
		"25-external-vlan-mac.network":    "[Match]\nName=ge-0-0-1.998\nMACAddress=52:54:00:19:45:30\n",
		"26-external-vlan-type.network":   "[Match]\nName=ge-0-0-1.997\nType=vlan\n",
		"27-external-vlan-driver.network": "[Match]\nName=ge-0-0-1.996\nDriver=8021q\n",
		"30-parent-mac.network":           "[Match]\nMACAddress=52:54:00:19:45:30\n",
	}
	for name, body := range extFiles {
		if err := os.WriteFile(filepath.Join(externalDir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	external := networkd.FindExternallyManaged(externalDir)

	parentGe1 := makeDeviceLink19454(600, "ge-0-0-1", macExt)
	parentGe2 := makeDeviceLink19454(601, "ge-0-0-2", macPlain)
	parentGe0 := makeDeviceLink19454(602, "ge-0-0-0", macPlain)
	parentFxp0 := makeDeviceLink19454(603, "fxp0", macPlain)
	parentEm0 := makeDeviceLink19454(604, "em0", macPlain)
	parentFab0 := &netlink.IPVlan{LinkAttrs: netlink.LinkAttrs{
		Index: 605, Name: "fab0", ParentIndex: 602, NetNsID: netnsIDLocal, HardwareAddr: macPlain,
	}}
	parentFab1 := &netlink.Bond{LinkAttrs: netlink.LinkAttrs{
		Index: 608, Name: "fab1", NetNsID: netnsIDLocal, HardwareAddr: macPlain,
	}}
	parentFab1Mem := makeDeviceLink19454(609, "ge-7-0-0", macPlain)
	parentLifeline := makeDeviceLink19454(607, "enp5s0", macPlain)
	parentMgmtLeaf := makeDeviceLink19454(611, "mgmt9", macPlain)
	// ge-0-0-3 has macProv (NOT in 30-parent-mac.network) so any provenance
	// rejection that accidentally returned false would leak into Unmanaged!
	parentGe3 := makeDeviceLink19454(612, "ge-0-0-3", macProv)

	// Surviving outer VLAN on ge-0-0-3 used as parent of a stacked QinQ inner VLAN.
	outerSurviving := makeVLANLink19454(613, "ge-0-0-3.50", 612, 50, macProv)
	// Stale outer VLAN on ge-0-0-3 that has a local stacked child (must NOT be deleted).
	outerStaleWithStacked := makeVLANLink19454(614, "ge-0-0-3.60", 612, 60, macProv)
	stackedInnerOnStale := makeVLANLink19454(615, "ge-0-0-3.60.200", 614, 200, macProv)
	// Stale outer VLAN on ge-0-0-3 that has a local stacked IPVLAN child (must NOT be deleted).
	outerStaleWithIPVLAN := makeVLANLink19454(616, "ge-0-0-3.61", 612, 61, macProv)
	stackedIPVLANOnStale := &netlink.IPVlan{LinkAttrs: netlink.LinkAttrs{
		Index: 617, Name: "ge-0-0-3.61.ovl", ParentIndex: 616, NetNsID: netnsIDLocal, HardwareAddr: macProv,
	}}

	// Protected parent / role VLAN candidates (must be preserved):
	fxpVLAN := makeVLANLink19454(620, "fxp0.100", 603, 100, macPlain)
	emVLAN := makeVLANLink19454(621, "em0.100", 604, 100, macPlain)
	fab0VLAN := makeVLANLink19454(622, "fab0.100", 605, 100, macPlain)
	fab0MemberVLAN := makeVLANLink19454(623, "ge-0-0-0.100", 602, 100, macPlain)
	fab1VLAN := makeVLANLink19454(624, "fab1.100", 608, 100, macPlain)
	fab1MemberVLAN := makeVLANLink19454(625, "ge-7-0-0.100", 609, 100, macPlain)
	lifelineVLAN := makeVLANLink19454(626, "enp5s0.100", 607, 100, macPlain)
	mgmtLeafVLAN := makeVLANLink19454(627, "mgmt9.100", 611, 100, macPlain)
	// ControlInterface "ge-0/0/2.10" where unit 10 carries vlan-id 250
	// (VlanID != Number): resolves via LogicalUnitDeviceKeyForRef to ge-0-0-2.250!
	dottedControlVLAN := makeVLANLink19454(628, "ge-0-0-2.250", 601, 250, macPlain)
	dottedControlChild := makeVLANLink19454(629, "ge-0-0-2.250.300", 628, 300, macPlain)

	// Provenance-rejected candidates on ge-0-0-3 (macProv NOT externally matched):
	qinqInner := makeVLANLink19454(630, "ge-0-0-3.50.200", 613, 200, macProv)
	svlan8021ad := &netlink.Vlan{
		LinkAttrs: netlink.LinkAttrs{
			Index: 631, Name: "ge-0-0-3.101", ParentIndex: 612, NetNsID: netnsIDLocal, HardwareAddr: macProv,
		},
		VlanId:       101,
		VlanProtocol: netlink.VLAN_PROTOCOL_8021AD,
	}
	foreignNSVLAN := &netlink.Vlan{
		LinkAttrs: netlink.LinkAttrs{
			Index: 632, Name: "ge-0-0-3.102", ParentIndex: 612, NetNsID: 0, HardwareAddr: macProv,
		},
		VlanId:       102,
		VlanProtocol: netlink.VLAN_PROTOCOL_8021Q,
	}
	wrongVIDVLAN := makeVLANLink19454(633, "ge-0-0-3.103", 612, 999, macProv)
	wrongParentVLAN := makeVLANLink19454(634, "ge-0-0-3.104", 601, 104, macProv)
	nonVLANDotted := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{
		Index: 635, Name: "ge-0-0-3.105", ParentIndex: 612, NetNsID: netnsIDLocal, HardwareAddr: macProv,
	}}
	// Concurrent-rename mismatch: net.Interface says ge-0-0-3.106, netlink says renamed.
	renamedVLAN := makeVLANLink19454(636, "ge-0-0-3.renamed", 612, 106, macProv)
	// Lenient-loaded #14574 VLAN ensured by programZoneMaps (absent from seen).
	lenientEnsuredVLAN := makeVLANLink19454(637, "ge-0-0-3.107", 612, 107, macProv)

	// Explicitly externally matched VLANs on ge-0-0-1 (must be preserved):
	externalNamedVLAN := makeVLANLink19454(640, "ge-0-0-1.999", 600, 999, macExt)
	externalNameMACVLAN := makeVLANLink19454(641, "ge-0-0-1.998", 600, 998, macExt)
	externalTypeVLAN := makeVLANLink19454(642, "ge-0-0-1.997", 600, 997, macExt)
	externalDriverVLAN := makeVLANLink19454(643, "ge-0-0-1.996", 600, 996, macExt)

	// Genuine stale xpf VLANs that MUST be deleted:
	// - ge-0-0-1.77 despite 30-parent-mac.network matching macExt;
	// - ge-0-0-2.99 on the same trunk as dotted control-interface ge-0/0/2.10 (vid 250);
	// - ge-0-0-3.78 even though a foreign-ns link (NetNsID: 0) carries ParentIndex == 652.
	staleWithParentMACRule := makeVLANLink19454(650, "ge-0-0-1.77", 600, 77, macExt)
	staleSiblingOfDottedControl := makeVLANLink19454(651, "ge-0-0-2.99", 601, 99, macPlain)
	staleWithForeignCollision := makeVLANLink19454(652, "ge-0-0-3.78", 612, 78, macProv)
	foreignCollidingChild := &netlink.Vlan{
		LinkAttrs: netlink.LinkAttrs{
			Index: 653, Name: "ge-0-0-3.78.foreign", ParentIndex: 652, NetNsID: 0, HardwareAddr: macProv,
		},
		VlanId:       9,
		VlanProtocol: netlink.VLAN_PROTOCOL_8021Q,
	}

	links := []netlink.Link{
		parentGe1, parentGe2, parentGe0, parentFxp0, parentEm0, parentFab0, parentFab1, parentFab1Mem,
		parentLifeline, parentMgmtLeaf, parentGe3,
		outerSurviving, outerStaleWithStacked, stackedInnerOnStale, outerStaleWithIPVLAN, stackedIPVLANOnStale,
		fxpVLAN, emVLAN, fab0VLAN, fab0MemberVLAN, fab1VLAN, fab1MemberVLAN, lifelineVLAN, mgmtLeafVLAN,
		dottedControlVLAN, dottedControlChild,
		qinqInner, svlan8021ad, foreignNSVLAN, wrongVIDVLAN, wrongParentVLAN, nonVLANDotted,
		renamedVLAN, lenientEnsuredVLAN,
		externalNamedVLAN, externalNameMACVLAN, externalTypeVLAN, externalDriverVLAN,
		staleWithParentMACRule, staleSiblingOfDottedControl, staleWithForeignCollision, foreignCollidingChild,
	}
	ifaces := make([]net.Interface, 0, len(links))
	for _, l := range links {
		ifName := l.Attrs().Name
		if l.Attrs().Index == 636 {
			// Simulate concurrent rename between interfaceLister and netlink lookup.
			ifName = "ge-0-0-3.106"
		}
		ifaces = append(ifaces, net.Interface{
			Index:        l.Attrs().Index,
			Name:         ifName,
			HardwareAddr: l.Attrs().HardwareAddr,
		})
	}

	cfg := &config.Config{
		System: config.SystemConfig{
			ManagementInterface: "mgmt9",
		},
		Chassis: config.ChassisConfig{
			Cluster: &config.ClusterConfig{
				ControlInterface: "ge-0/0/2.10",
				FabricInterface:  "fab0",
				Fabric1Interface: "fab1",
			},
		},
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"fab0": {
					Name:              "fab0",
					LocalFabricMember: "ge-0/0/0",
				},
				"fab1": {
					Name:          "fab1",
					FabricMembers: []string{"ge-7/0/0"},
				},
				"ge-0/0/2": {
					Name:        "ge-0/0/2",
					VlanTagging: true,
					Units: map[int]*config.InterfaceUnit{
						10: {Number: 10, VlanID: 250},
					},
				},
			},
		},
	}

	oldLister, oldDelete, oldProt := interfaceLister, linkDelete, protectedInterfaceResolver
	t.Cleanup(func() {
		interfaceLister, linkDelete, protectedInterfaceResolver = oldLister, oldDelete, oldProt
	})

	SetProtectedInterfaceResolver(func() map[string]bool {
		return map[string]bool{"fxp0": true, "enp5s0": true}
	})
	interfaceLister = func() ([]net.Interface, error) { return ifaces, nil }
	deleted := make(map[string]bool)
	linkDelete = func(link netlink.Link) error {
		deleted[link.Attrs().Name] = true
		return nil
	}

	result := newTestCompileResult19454(links, ifaces)
	result.ensuredVLANIfindexes = map[int]bool{637: true}
	// fxp0 and enp5s0 are intentionally omitted from seen (like a rolled-back /
	// empty config), while em0, mgmt9, fab1's member, ge-0-0-0..3, and
	// ge-0-0-3.50 are in seen.
	seen := map[string]bool{
		"ge-0-0-0":    true,
		"ge-0-0-1":    true,
		"ge-0-0-2":    true,
		"ge-0-0-3":    true,
		"ge-0-0-3.50": true,
		"ge-7-0-0":    true,
		"em0":         true,
		"mgmt9":       true,
	}
	stripUnmanagedInterfaces(cfg, result, seen, external)

	wantDeleted := map[string]bool{
		"ge-0-0-1.77": true,
		"ge-0-0-2.99": true,
		"ge-0-0-3.78": true,
		"mgmt9.100":   true,
	}
	if len(deleted) != len(wantDeleted) {
		t.Fatalf("deleted = %v, want exactly %v", deleted, wantDeleted)
	}
	for name := range wantDeleted {
		if !deleted[name] {
			t.Fatalf("expected %q to be deleted; deleted=%v", name, deleted)
		}
	}
	if len(result.ManagedInterfaces) != 0 {
		t.Fatalf("no protected, ensured, stacked, or non-xpf dotted interface should be marked Unmanaged: %+v", result.ManagedInterfaces)
	}

	// Dedicated check for bare ControlInterface ("hb0") without relying on
	// protectedInterfaceResolver: hb0.100 must remain untouched even when hb0
	// is in seen.
	t.Run("bare_control_interface_vlan_protected", func(t *testing.T) {
		SetProtectedInterfaceResolver(nil)
		parentHb0 := makeDeviceLink19454(660, "hb0", macPlain)
		hbVLAN := makeVLANLink19454(661, "hb0.100", 660, 100, macPlain)
		hbIfaces := []net.Interface{
			{Index: 660, Name: "hb0", HardwareAddr: macPlain},
			{Index: 661, Name: "hb0.100", HardwareAddr: macPlain},
		}
		hbLinks := []netlink.Link{parentHb0, hbVLAN}
		interfaceLister = func() ([]net.Interface, error) { return hbIfaces, nil }
		hbDeleted := make(map[string]bool)
		linkDelete = func(link netlink.Link) error {
			hbDeleted[link.Attrs().Name] = true
			return nil
		}
		hbCfg := &config.Config{
			Chassis: config.ChassisConfig{
				Cluster: &config.ClusterConfig{ControlInterface: "hb0"},
			},
		}
		hbResult := newTestCompileResult19454(hbLinks, hbIfaces)
		stripUnmanagedInterfaces(hbCfg, hbResult, map[string]bool{"hb0": true}, networkd.ExternalMatchSet{})
		if len(hbDeleted) != 0 {
			t.Fatalf("bare control-interface VLAN must not be deleted; deleted=%v", hbDeleted)
		}
		if len(hbResult.ManagedInterfaces) != 0 {
			t.Fatalf("bare control-interface VLAN must not be marked Unmanaged: %+v", hbResult.ManagedInterfaces)
		}
	})
}

// TestCompileZonesPreservesLenientEnsuredVLAN19454 drives compileZones end-to-end
// on a lenient-loaded #14574 config (parent omits vlan-tagging while a zoned
// unit carries vlan-id 100) to prove result.ensuredVLANIfindexes is populated
// from st.writtenVlanIface and protects the ensured VLAN while still deleting
// an unconfigured stale sibling (.200).
//
// RED-on-revert: removing result.ensuredVLANIfindexes propagation in
// compileZones causes stripUnmanagedInterfaces to delete ge-0-0-1.100.
func TestCompileZonesPreservesLenientEnsuredVLAN19454(t *testing.T) {
	mac := mustParseMAC19454(t, "52:54:00:19:45:40")
	parent := makeDeviceLink19454(700, "ge-0-0-1", mac)
	lenient100 := makeVLANLink19454(701, "ge-0-0-1.100", 700, 100, mac)
	stale200 := makeVLANLink19454(702, "ge-0-0-1.200", 700, 200, mac)

	ifaces := []net.Interface{
		{Index: 700, Name: "ge-0-0-1", HardwareAddr: mac},
		{Index: 701, Name: "ge-0-0-1.100", HardwareAddr: mac},
		{Index: 702, Name: "ge-0-0-1.200", HardwareAddr: mac},
	}
	links := []netlink.Link{parent, lenient100, stale200}

	oldEnsure := ensureVLANSubInterfaceFn
	oldLister, oldDelete := interfaceLister, linkDelete
	oldAddrByName, oldAddrList, oldSetMTU := addrLinkByNameSeam, addrListSeam, linkSetMTUSeam
	t.Cleanup(func() {
		ensureVLANSubInterfaceFn = oldEnsure
		interfaceLister, linkDelete = oldLister, oldDelete
		addrLinkByNameSeam, addrListSeam, linkSetMTUSeam = oldAddrByName, oldAddrList, oldSetMTU
	})

	ensureVLANSubInterfaceFn = func(parentName string, vlanID int, disabled bool) (int, bool, error) {
		if parentName == "ge-0-0-1" && vlanID == 100 {
			return 701, false, nil
		}
		return 0, false, unix.ENODEV
	}
	interfaceLister = func() ([]net.Interface, error) { return ifaces, nil }
	addrLinkByNameSeam = func(name string) (netlink.Link, error) {
		for _, l := range links {
			if l.Attrs().Name == name {
				return l, nil
			}
		}
		return nil, netlink.LinkNotFoundError{}
	}
	addrListSeam = func(link netlink.Link, family int) ([]netlink.Addr, error) {
		return nil, nil
	}
	linkSetMTUSeam = func(netlink.Link, int) error { return nil }
	var deleted []string
	linkDelete = func(link netlink.Link) error {
		deleted = append(deleted, link.Attrs().Name)
		return nil
	}

	cfg := &config.Config{
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"ge-0/0/1": {
					Name:        "ge-0/0/1",
					VlanTagging: false, // #14574 lenient-loaded shape
					Units: map[int]*config.InterfaceUnit{
						100: {Number: 100, VlanID: 100},
					},
				},
			},
		},
		Security: config.SecurityConfig{
			Zones: map[string]*config.ZoneConfig{
				"trust": {
					Name:       "trust",
					Interfaces: []string{"ge-0/0/1.100"},
				},
			},
		},
	}

	result := newTestCompileResult19454(links, ifaces)
	result.ZoneIDs = make(map[string]uint32)
	result.genericXDPIfindexes = make(map[int]bool)
	result.rxTagStripOffCache = map[string]bool{"ge-0-0-1": true}
	result.ethtoolApplied = make(map[string]bool)
	if err := compileZones(&recordingDP16634{}, cfg, result); err != nil {
		t.Fatalf("compileZones failed: %v", err)
	}
	if !result.ensuredVLANIfindexes[701] {
		t.Fatalf("expected ensuredVLANIfindexes[701] == true, got %v", result.ensuredVLANIfindexes)
	}
	if len(deleted) != 1 || deleted[0] != "ge-0-0-1.200" {
		t.Fatalf("deleted = %v, want [ge-0-0-1.200] (lenient ge-0-0-1.100 must be preserved)", deleted)
	}
}
