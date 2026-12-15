package dataplane

import (
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/networkd"
	"github.com/vishvananda/netlink"
)

// TestStripUnmanagedInterfacesAndStaleVLANPreserveOnIncompleteExternalScan19908
// pins the compiler-side half of #19908: when external networkd ownership
// discovery is incomplete (e.g. an unreadable external .network candidate),
// stripUnmanagedInterfaces must NOT append unmanaged rows (nor tear down links)
// and stale-VLAN cleanup must NOT delete VLAN children; conversely, a genuinely
// empty external directory still permits normal stale-VLAN deletion.
func TestStripUnmanagedInterfacesAndStaleVLANPreserveOnIncompleteExternalScan19908(t *testing.T) {
	parentMAC, err := net.ParseMAC("52:54:00:aa:bb:01")
	if err != nil {
		t.Fatal(err)
	}
	unconfMAC, err := net.ParseMAC("52:54:00:aa:bb:02")
	if err != nil {
		t.Fatal(err)
	}

	parentLink := makeDeviceLink19454(701, "ge-0-0-1", parentMAC)
	vlanLink := makeVLANLink19454(702, "ge-0-0-1.999", 701, 999, parentMAC)
	unconfLink := makeDeviceLink19454(703, "enp9s0", unconfMAC)

	allIfaces := []net.Interface{
		{Index: 701, Name: "ge-0-0-1", HardwareAddr: parentMAC},
		{Index: 702, Name: "ge-0-0-1.999", HardwareAddr: parentMAC},
		{Index: 703, Name: "enp9s0", HardwareAddr: unconfMAC},
	}

	// Build a real incomplete ExternalMatchSet using a symlink-to-directory
	// candidate (produces EISDIR on ReadFile even when tests run as root).
	incompleteDir := t.TempDir()
	sub := filepath.Join(incompleteDir, "dir-target")
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(sub, filepath.Join(incompleteDir, "20-unreadable.network")); err != nil {
		t.Fatal(err)
	}
	incompleteSet, scanErr := networkd.FindExternallyManagedErr(incompleteDir)
	if scanErr == nil || !incompleteSet.Incomplete() {
		t.Fatalf("fixture premise: expected incomplete scan with error, got incomplete=%v err=%v",
			incompleteSet.Incomplete(), scanErr)
	}

	t.Run("incomplete scan spares both unconfigured interface and stale VLAN child", func(t *testing.T) {
		oldLister, oldDelete := interfaceLister, linkDelete
		t.Cleanup(func() { interfaceLister, linkDelete = oldLister, oldDelete })

		interfaceLister = func() ([]net.Interface, error) { return allIfaces, nil }
		linkDelete = func(link netlink.Link) error {
			t.Fatalf("must not delete VLAN %q when external ownership scan is incomplete", link.Attrs().Name)
			return nil
		}

		cfg := &config.Config{
			Interfaces: config.InterfacesConfig{
				Interfaces: map[string]*config.InterfaceConfig{
					"ge-0/0/1": {Name: "ge-0/0/1"},
				},
			},
		}
		result := newTestCompileResult19454([]netlink.Link{parentLink, vlanLink, unconfLink}, allIfaces)
		stripUnmanagedInterfaces(cfg, result, map[string]bool{"ge-0-0-1": true}, incompleteSet)

		if len(result.ManagedInterfaces) != 0 {
			t.Fatalf("incomplete scan must not emit unmanaged interfaces, got %+v", result.ManagedInterfaces)
		}
	})

	t.Run("complete empty directory still deletes stale VLAN child", func(t *testing.T) {
		oldLister, oldDelete := interfaceLister, linkDelete
		t.Cleanup(func() { interfaceLister, linkDelete = oldLister, oldDelete })

		emptySet, err := networkd.FindExternallyManagedErr(t.TempDir())
		if err != nil || emptySet.Incomplete() {
			t.Fatalf("empty dir must be complete, got incomplete=%v err=%v", emptySet.Incomplete(), err)
		}

		onlyVLAN := []net.Interface{
			{Index: 701, Name: "ge-0-0-1", HardwareAddr: parentMAC},
			{Index: 702, Name: "ge-0-0-1.999", HardwareAddr: parentMAC},
		}
		interfaceLister = func() ([]net.Interface, error) { return onlyVLAN, nil }
		var deleted []string
		linkDelete = func(link netlink.Link) error {
			deleted = append(deleted, link.Attrs().Name)
			return nil
		}

		cfg := &config.Config{
			Interfaces: config.InterfacesConfig{
				Interfaces: map[string]*config.InterfaceConfig{
					"ge-0/0/1": {Name: "ge-0/0/1"},
				},
			},
		}
		result := newTestCompileResult19454([]netlink.Link{parentLink, vlanLink}, onlyVLAN)
		stripUnmanagedInterfaces(cfg, result, map[string]bool{"ge-0-0-1": true}, emptySet)

		if len(deleted) != 1 || deleted[0] != "ge-0-0-1.999" {
			t.Fatalf("complete empty dir deleted = %v, want [ge-0-0-1.999]", deleted)
		}
	})
}
