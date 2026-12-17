package dataplane

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/networkd"
	"github.com/vishvananda/netlink"
)

// TestStripUnmanagedInterfacesPreservesPermanentMACExternalMatch20693 pins
// #20693 end-to-end across compiler_iface.go and networkd.Apply:
//   - An unmanaged NIC whose running MAC R differs from its factory permanent
//     MAC P matching an external PermanentMACAddress=P rule (or R+P) is neither
//     stripped nor written as ActivationPolicy=always-down.
//   - When the external rule also carries an unparsed predicate (Driver=igb),
//     the compiler propagates PermanentMACAddress=P into InterfaceConfig so
//     networkd.Apply preserves it without writing always-down.
//   - A NIC with a confirmed different permanent MAC P2 != P remains unmatched.
//   - A stale VLAN child on a parent whose factory permanent MAC matches
//     PermanentMACAddress=P is NOT deleted.
func TestStripUnmanagedInterfacesPreservesPermanentMACExternalMatch20693(t *testing.T) {
	runningMAC, err := net.ParseMAC("52:54:00:11:22:33")
	if err != nil {
		t.Fatal(err)
	}
	permMAC, err := net.ParseMAC("52:54:00:aa:bb:cc")
	if err != nil {
		t.Fatal(err)
	}
	otherPermMAC, err := net.ParseMAC("52:54:00:dd:ee:ff")
	if err != nil {
		t.Fatal(err)
	}

	t.Run("R!=P matching PermanentMACAddress=P skips immediate teardown and always-down", func(t *testing.T) {
		const ifindex = 4931
		oldLister := interfaceLister
		t.Cleanup(func() { interfaceLister = oldLister })
		interfaceLister = func() ([]net.Interface, error) {
			return []net.Interface{{
				Index:        ifindex,
				Name:         "enp9s0",
				HardwareAddr: runningMAC,
			}}, nil
		}

		externalDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(externalDir, "20-factory.network"),
			[]byte("[Match]\nPermanentMACAddress=52:54:00:aa:bb:cc\n\n[Network]\nDHCP=yes\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		external := networkd.FindExternallyManaged(externalDir)
		result := &CompileResult{linkIdxMap: map[int]netlink.Link{
			ifindex: &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{
				Index:        ifindex,
				Name:         "enp9s0",
				HardwareAddr: runningMAC,
				PermHWAddr:   permMAC,
			}},
		}}

		stripUnmanagedInterfaces(&config.Config{}, result, map[string]bool{}, external)
		if len(result.ManagedInterfaces) != 0 {
			t.Fatalf("externally matched PermanentMACAddress NIC was stripped/marked unmanaged: %+v", result.ManagedInterfaces)
		}
	})

	t.Run("R!=P with Driver+PermanentMACAddress propagates PermanentMACAddress into InterfaceConfig", func(t *testing.T) {
		const ifindex = 4932
		oldLister := interfaceLister
		t.Cleanup(func() { interfaceLister = oldLister })
		interfaceLister = func() ([]net.Interface, error) {
			return []net.Interface{{
				Index:        ifindex,
				Name:         "enp9s1",
				HardwareAddr: runningMAC,
			}}, nil
		}

		externalDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(externalDir, "20-driver-factory.network"),
			[]byte("[Match]\nDriver=igb\nPermanentMACAddress=52:54:00:aa:bb:cc\n\n[Network]\nDHCP=yes\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		external := networkd.FindExternallyManaged(externalDir)
		result := &CompileResult{linkIdxMap: map[int]netlink.Link{
			ifindex: &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{
				Index:        ifindex,
				Name:         "enp9s1",
				HardwareAddr: runningMAC,
				PermHWAddr:   permMAC,
			}},
		}}

		stripUnmanagedInterfaces(&config.Config{}, result, map[string]bool{}, external)
		if len(result.ManagedInterfaces) != 1 {
			t.Fatalf("ManagedInterfaces len = %d, want 1", len(result.ManagedInterfaces))
		}
		got := result.ManagedInterfaces[0]
		if got.MACAddress != runningMAC.String() || got.PermanentMACAddress != permMAC.String() {
			t.Fatalf("InterfaceConfig MACs = (run=%q, perm=%q), want (%q, %q)",
				got.MACAddress, got.PermanentMACAddress, runningMAC.String(), permMAC.String())
		}
		if !external.MatchesForApplyWithPermMAC(got.Name, got.MACAddress, got.PermanentMACAddress) {
			t.Fatal("networkd MatchesForApplyWithPermMAC must preserve InterfaceConfig carrying PermanentMACAddress")
		}
		// Full Apply check: no always-down unit is emitted over the Driver+PermanentMACAddress rule.
		_ = networkd.NewInDir(externalDir).Apply(result.ManagedInterfaces)
		if _, err := os.Stat(filepath.Join(externalDir, networkd.FilePrefix+"enp9s1.network")); !os.IsNotExist(err) {
			t.Fatalf("Apply wrote always-down unit overriding Driver+PermanentMACAddress rule; stat err=%v", err)
		}
	})

	t.Run("confirmed different PermanentMACAddress stays unmatched", func(t *testing.T) {
		const ifindex = 4933
		oldLister := interfaceLister
		t.Cleanup(func() { interfaceLister = oldLister })
		interfaceLister = func() ([]net.Interface, error) {
			return []net.Interface{{
				Index:        ifindex,
				Name:         "enp9s2",
				HardwareAddr: permMAC, // running MAC happens to equal P, but factory P2 != P
			}}, nil
		}

		externalDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(externalDir, "20-factory.network"),
			[]byte("[Match]\nPermanentMACAddress=52:54:00:aa:bb:cc\n\n[Network]\nDHCP=yes\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		external := networkd.FindExternallyManaged(externalDir)
		result := &CompileResult{linkIdxMap: map[int]netlink.Link{
			ifindex: &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{
				Index:        ifindex,
				Name:         "enp9s2",
				HardwareAddr: permMAC,
				PermHWAddr:   otherPermMAC,
			}},
		}}

		stripUnmanagedInterfaces(&config.Config{}, result, map[string]bool{}, external)
		if len(result.ManagedInterfaces) != 1 || !result.ManagedInterfaces[0].Unmanaged {
			t.Fatalf("NIC with confirmed different permMAC should be marked unmanaged, got %+v", result.ManagedInterfaces)
		}
		got := result.ManagedInterfaces[0]
		if external.MatchesForApplyWithPermMAC(got.Name, got.MACAddress, got.PermanentMACAddress) {
			t.Fatal("confirmed different permMAC must NOT match PermanentMACAddress=P in MatchesForApplyWithPermMAC")
		}
		if got.PermanentMACAddress != otherPermMAC.String() {
			t.Fatalf("PermanentMACAddress = %q, want %q", got.PermanentMACAddress, otherPermMAC.String())
		}
		// Full Apply check: networkd emits always-down for unmanaged unmatched NIC.
		_ = networkd.NewInDir(externalDir).Apply(result.ManagedInterfaces)
		data, err := os.ReadFile(filepath.Join(externalDir, networkd.FilePrefix+"enp9s2.network"))
		if err != nil || !strings.Contains(string(data), "ActivationPolicy=always-down") {
			t.Fatalf("expected always-down network unit for unmatched permMAC, got %q err=%v", data, err)
		}
	})

	t.Run("VLAN parent matched by PermanentMACAddress=P with R!=P protects child VLAN", func(t *testing.T) {
		const parentIdx = 4940
		const vlanIdx = 4941
		parent := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{
			Index:        parentIdx,
			Name:         "ge-0-0-9",
			HardwareAddr: runningMAC,
			PermHWAddr:   permMAC,
		}}
		vlan := &netlink.Vlan{
			LinkAttrs: netlink.LinkAttrs{
				Index:        vlanIdx,
				ParentIndex:  parentIdx,
				NetNsID:      netnsIDLocal,
				Name:         "ge-0-0-9.100",
				HardwareAddr: runningMAC,
			},
			VlanId: 100,
		}

		oldLister, oldDelete := interfaceLister, linkDelete
		t.Cleanup(func() { interfaceLister, linkDelete = oldLister, oldDelete })
		interfaceLister = func() ([]net.Interface, error) {
			return []net.Interface{
				{Index: parentIdx, Name: "ge-0-0-9", HardwareAddr: runningMAC},
				{Index: vlanIdx, Name: "ge-0-0-9.100", HardwareAddr: runningMAC},
			}, nil
		}
		var deleted []string
		linkDelete = func(link netlink.Link) error {
			deleted = append(deleted, link.Attrs().Name)
			return nil
		}

		externalDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(externalDir, "20-parent-factory.network"),
			[]byte("[Match]\nPermanentMACAddress=52:54:00:aa:bb:cc\n\n[Network]\nDHCP=yes\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		external := networkd.FindExternallyManaged(externalDir)
		result := &CompileResult{
			linkIdxMap: map[int]netlink.Link{
				parentIdx: parent,
				vlanIdx:   vlan,
			},
		}

		stripUnmanagedInterfaces(&config.Config{}, result, map[string]bool{}, external)
		if len(deleted) != 0 {
			t.Fatalf("stale VLAN on externally matched PermanentMACAddress parent was deleted: %v", deleted)
		}
		if len(result.ManagedInterfaces) != 0 {
			t.Fatalf("externally matched parent/VLAN leaked into ManagedInterfaces: %+v", result.ManagedInterfaces)
		}
	})
}
