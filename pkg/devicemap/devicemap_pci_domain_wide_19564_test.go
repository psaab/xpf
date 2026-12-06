package devicemap

import (
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/vishvananda/netlink"
)

// #19564: EnumeratePresentNICs must preserve PCI identity for NICs in wide
// Linux PCI domains (>= 0x10000, up to 32-bit ffffffff), sort them in numeric
// PCI domain order (not raw string order where "10000:..." precedes "2000:..."),
// and let Resolve bind a RETH member by its wide-domain PCI address.
//
// FAIL-ON-REVERT: reverting wide-domain support in netname.PCIAddrFromDevicePath
// strips PCIAddr to "" on the 10000:e1:00.0 and ffffffff:01:00.0 NICs so the
// RETH device-map entry goes UNBOUND; reverting numeric PCI sorting puts
// 10000:e1:00.0 ahead of 2000:01:00.0.
func TestEnumerateAndResolveWideDomain19564(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "class", "net")
	specs := []struct {
		name string
		hw   string
		mac  string
	}{
		{"enP65536p225s0", filepath.Join(base, "devices", "pci10000:e0", "10000:e0:01.0", "10000:e1:00.0"), "02:10:00:00:e1:00"},
		{"enP8192p1s0", filepath.Join(base, "devices", "pci2000:00", "2000:01:00.0"), "02:00:20:00:01:00"},
		{"enp8s0", filepath.Join(base, "devices", "pci0000:00", "0000:08:00.0"), "02:00:00:00:08:00"},
		{"eth3", filepath.Join(base, "devices", "pciffffffff:00", "ffffffff:01:00.0"), "02:ff:ff:ff:01:00"},
	}
	macs := make(map[string]string, len(specs))
	for _, s := range specs {
		macs[s.name] = s.mac
		if err := os.MkdirAll(s.hw, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(root, s.name), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(s.hw, filepath.Join(root, s.name, "device")); err != nil {
			t.Fatal(err)
		}
	}
	savedDir, savedLink := sysClassNetDir, linkByName
	sysClassNetDir = root
	linkByName = func(name string) (netlink.Link, error) {
		hw, _ := net.ParseMAC(macs[name])
		return &netlink.Device{LinkAttrs: netlink.LinkAttrs{Name: name, HardwareAddr: hw, PermHWAddr: hw}}, nil
	}
	t.Cleanup(func() { sysClassNetDir, linkByName = savedDir, savedLink })

	nics, err := EnumeratePresentNICs()
	if err != nil {
		t.Fatalf("EnumeratePresentNICs: %v", err)
	}
	wantOrder := []string{"0000:08:00.0", "2000:01:00.0", "10000:e1:00.0", "ffffffff:01:00.0"}
	if len(nics) != len(wantOrder) {
		t.Fatalf("got %d NICs (%+v), want %d", len(nics), nics, len(wantOrder))
	}
	for i, wantPCI := range wantOrder {
		if nics[i].PCIAddr != wantPCI {
			t.Fatalf("nics[%d].PCIAddr = %q (name=%s), want %q (full list: %+v)",
				i, nics[i].PCIAddr, nics[i].Name, wantPCI, nics)
		}
	}

	entries := []config.DeviceMapEntry{
		{LogicalName: "ge-0/0/3", PCIAddr: "10000:e1:00.0"},
	}
	bindings := Resolve(entries, nics, map[string]bool{"ge-0-0-3": true})
	if len(bindings) != 1 || !bindings[0].Status.Bound() {
		t.Fatalf("RETH member at 10000:e1:00.0 must bind, got %+v", bindings)
	}
	if bindings[0].CurrentNIC != "enP65536p225s0" {
		t.Fatalf("bound wrong NIC: %+v", bindings[0])
	}
}
