package netname

import (
	"os"
	"path/filepath"
	"sort"
	"testing"
)

// #19564: Linux sysfs formats PCI device names with "%04x:%02x:%02x.%d"
// (minimum 4 hex digits; 32-bit domains >= 0x10000 such as Intel VMD emit
// 5-8 lowercase hex digits with no redundant leading zero, e.g. 10000:e1:00.0
// or ffffffff:ff:1f.7).
//
// FAIL-ON-REVERT: restoring the fixed-offset 4-digit check in
// PCIAddrFromDevicePath makes every domain >= 0x10000 row return "" (and
// lets malformed/non-hex 4-digit-shaped garbage slip through).
func TestPCIAddrFromDevicePathWideDomain19564(t *testing.T) {
	cases := []struct {
		name string
		path string
		want string
	}{
		// Wide PCI domains (>= 0x10000, 5..8 hex digits).
		{"vmd 5-digit direct", "/sys/devices/pci10000:e0/10000:e0:01.0/10000:e1:00.0", "10000:e1:00.0"},
		{"vmd full ancestor chain", "/sys/devices/pci0000:e0/0000:e0:00.0/pci10000:e0/10000:e0:01.0/10000:e1:00.0", "10000:e1:00.0"},
		{"6199 domain 0x10000", "/sys/devices/pci10000:00/10000:01:00.0", "10000:01:00.0"},
		{"5-digit bare bdf", "10000:e1:00.0", "10000:e1:00.0"},
		{"5-digit max", "/sys/devices/pcifffff:00/fffff:01:00.0", "fffff:01:00.0"},
		{"6-digit domain", "/sys/devices/pciabcdef:10/abcdef:12:1f.7", "abcdef:12:1f.7"},
		{"7-digit domain", "/sys/devices/pci1234567:00/1234567:0a:00.1", "1234567:0a:00.1"},
		{"8-digit uint32 max", "/sys/devices/pciffffffff:ff/ffffffff:ff:1f.7", "ffffffff:ff:1f.7"},
		// virtio immediate-parent check under wide PCI domains.
		{"virtio 5-digit domain", "/sys/devices/pci10000:00/10000:00:03.0/virtio0", "10000:00:03.0"},
		{"virtio 8-digit domain", "/sys/devices/pci12345678:00/12345678:01:00.0/virtio2", "12345678:01:00.0"},
		// Non-PCI tails / non-PCI intermediate dirs must still yield "".
		{"usb behind wide xhci", "/sys/devices/pci10000:00/10000:00:14.0/usb2/2-1/2-1:1.0", ""},
		{"virtio net child wide", "/sys/devices/pci10000:00/10000:00:03.0/virtio0/net/eth0", ""},
		{"virtio behind non-pci intermediate", "/sys/devices/pci0000:00/0000:00:14.0/non_pci/virtio0", ""},
		// Controls: canonical 4-digit domains keep working.
		{"4-digit min", "/sys/devices/pci0000:00/0000:00:00.0", "0000:00:00.0"},
		{"4-digit max", "/sys/devices/pciffff:ff/ffff:ff:1f.7", "ffff:ff:1f.7"},
		// Malformed / overflowing / non-canonical / non-hex must return "".
		{"4-digit slot out of range", "/sys/devices/pci0000:00/0000:01:20.0", ""},
		{"4-digit func out of range 8", "/sys/devices/pci0000:00/0000:01:00.8", ""},
		{"4-digit uppercase bus", "/sys/devices/pci0000:00/0000:E1:00.0", ""},
		{"leading zero 5-digit", "/sys/devices/pci00000:00/00000:01:00.0", ""},
		{"leading zero 5-digit nonzero", "/sys/devices/pci01000:00/01000:01:00.0", ""},
		{"leading zero 5-digit 0ffff", "/sys/devices/pci0ffff:00/0ffff:01:00.0", ""},
		{"leading zero 6-digit 010000", "/sys/devices/pci010000:00/010000:01:00.0", ""},
		{"leading zeros 8-digit zero", "/sys/devices/pci00000000:00/00000000:01:00.0", ""},
		{"leading zeros 8-digit wide", "/sys/devices/pci00010000:00/00010000:01:00.0", ""},
		{"9-digit uint32 overflow", "/sys/devices/pci100000000:00/100000000:01:00.0", ""},
		{"3-digit domain too short", "/sys/devices/pci000:00/000:01:00.0", ""},
		{"uppercase hex", "/sys/devices/pci10000:e0/10000:E1:00.0", ""},
		{"non-hex domain", "/sys/devices/pci0000:00/xxxx:01:00.0", ""},
		{"non-hex bus", "/sys/devices/pci10000:00/10000:g1:00.0", ""},
		{"slot out of 5-bit range", "/sys/devices/pci10000:00/10000:01:20.0", ""},
		{"func out of 3-bit range 8", "/sys/devices/pci10000:00/10000:01:00.8", ""},
		{"func out of 3-bit range hex", "/sys/devices/pci10000:00/10000:01:00.a", ""},
		{"two-digit func", "/sys/devices/pci10000:00/10000:01:00.00", ""},
		{"missing func", "/sys/devices/pci10000:00/10000:01:00.", ""},
		{"trailing slash wide", "/sys/devices/pci10000:e0/10000:e1:00.0/", "10000:e1:00.0"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := PCIAddrFromDevicePath(tc.path); got != tc.want {
				t.Fatalf("PCIAddrFromDevicePath(%q) = %q, want %q", tc.path, got, tc.want)
			}
		})
	}
}

func TestParseAndFormatPCIAddrWideDomain19564(t *testing.T) {
	cases := []struct {
		raw  string
		want PCIAddr
	}{
		{"0000:00:00.0", PCIAddr{Domain: 0x0, Bus: 0x00, Slot: 0x00, Func: 0}},
		{"ffff:ff:1f.7", PCIAddr{Domain: 0xffff, Bus: 0xff, Slot: 0x1f, Func: 7}},
		{"10000:01:00.0", PCIAddr{Domain: 0x10000, Bus: 0x01, Slot: 0x00, Func: 0}},
		{"10000:e1:00.0", PCIAddr{Domain: 0x10000, Bus: 0xe1, Slot: 0x00, Func: 0}},
		{"abcdef:12:1f.7", PCIAddr{Domain: 0xabcdef, Bus: 0x12, Slot: 0x1f, Func: 7}},
		{"ffffffff:ff:1f.7", PCIAddr{Domain: 0xffffffff, Bus: 0xff, Slot: 0x1f, Func: 7}},
	}
	for _, tc := range cases {
		t.Run(tc.raw, func(t *testing.T) {
			got, ok := ParsePCIAddr(tc.raw)
			if !ok {
				t.Fatalf("ParsePCIAddr(%q) = false, want true", tc.raw)
			}
			if got != tc.want {
				t.Fatalf("ParsePCIAddr(%q) = %+v, want %+v", tc.raw, got, tc.want)
			}
			if formatted := got.String(); formatted != tc.raw {
				t.Fatalf("PCIAddr(%+v).String() = %q, want %q", got, formatted, tc.raw)
			}
		})
	}

	// FromPCIAddr derives systemd-predictable primary names <= 15 bytes
	// (Linux IFNAMSIZ - 1) and fails closed ("") when a wide domain produces
	// >= 16 bytes (which udev refuses as a primary name and .link
	// OriginalName= cannot match) or overflows 32 bits.
	fromCases := []struct {
		name          string
		addr          string
		multifunction bool
		want          string
	}{
		{"wide 14B single-func", "10000:e1:00.0", false, "enP65536p225s0"},
		{"wide 14B multifunc", "10000:01:00.0", true, "enP65536p1s0f0"},
		{"wide exact 15B boundary", "10000:10:00.1", false, "enP65536p16s0f1"},
		{"wide 16B multifunc fail-closed", "10000:e1:00.0", true, ""},
		{"wide 16B slot boundary fail-closed", "10000:10:10.1", false, ""},
		{"uint32 max 22B fail-closed", "ffffffff:ff:1f.7", false, ""},
		{"uint32 overflow", "100000000:01:00.0", false, ""},
	}
	for _, tc := range fromCases {
		t.Run("FromPCIAddr/"+tc.name, func(t *testing.T) {
			if got := FromPCIAddr(tc.addr, tc.multifunction); got != tc.want {
				t.Fatalf("FromPCIAddr(%q, %v) = %q, want %q", tc.addr, tc.multifunction, got, tc.want)
			}
		})
	}
}

func TestComparePCIAddrNumericOrder19564(t *testing.T) {
	// Raw string sort puts "10000:..." before "1000:..." and "2000:..." because
	// ASCII '0' (0x30) < ':' (0x3a). ComparePCIAddr must order numerically by
	// (domain, bus, slot, func), with non-canonical values ordered before
	// canonical PCI addresses via plain string order.
	got := []string{
		"ffffffff:ff:1f.7",
		"100000:01:00.0",
		"10000:e1:00.0",
		"10000:01:1f.0",
		"10000:01:02.0",
		"10000:01:00.1",
		"10000:01:00.0",
		"ffff:ff:1f.7",
		"2000:01:00.0",
		"1000:01:00.0",
		"0000:08:00.0",
		"bad-b",
		"bad-a",
		"",
	}
	want := []string{
		"",
		"bad-a",
		"bad-b",
		"0000:08:00.0",
		"1000:01:00.0",
		"2000:01:00.0",
		"ffff:ff:1f.7",
		"10000:01:00.0",
		"10000:01:00.1",
		"10000:01:02.0",
		"10000:01:1f.0",
		"10000:e1:00.0",
		"100000:01:00.0",
		"ffffffff:ff:1f.7",
	}
	sort.Slice(got, func(i, j int) bool {
		return ComparePCIAddr(got[i], got[j]) < 0
	})
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("sorted[%d] = %q, want %q (full: %v)", i, got[i], want[i], got)
		}
	}
	// Reflexivity (equality) and antisymmetry on canonical and non-canonical pairs.
	for _, s := range want {
		if cmp := ComparePCIAddr(s, s); cmp != 0 {
			t.Fatalf("ComparePCIAddr(%q, %q) = %d, want 0", s, s, cmp)
		}
	}
	if cmp := ComparePCIAddr("bad-a", "bad-b"); cmp >= 0 {
		t.Fatalf("ComparePCIAddr(bad-a, bad-b) = %d, want < 0", cmp)
	}
	if cmp := ComparePCIAddr("bad-b", "bad-a"); cmp <= 0 {
		t.Fatalf("ComparePCIAddr(bad-b, bad-a) = %d, want > 0", cmp)
	}
	if cmp := ComparePCIAddr("bad-z", "0000:00:00.0"); cmp >= 0 {
		t.Fatalf("ComparePCIAddr(bad-z, 0000:00:00.0) = %d, want < 0", cmp)
	}
	if cmp := ComparePCIAddr("0000:00:00.0", "bad-z"); cmp <= 0 {
		t.Fatalf("ComparePCIAddr(0000:00:00.0, bad-z) = %d, want > 0", cmp)
	}
}

func TestPCIAddrForNetdevInWideDomain19564(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "class", "net")
	hw := filepath.Join(base, "devices", "pci10000:e0", "10000:e0:01.0", "10000:e1:00.0")
	if err := os.MkdirAll(hw, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "ge-0-0-3"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(hw, filepath.Join(root, "ge-0-0-3", "device")); err != nil {
		t.Fatal(err)
	}
	if got := PCIAddrForNetdevIn(root, "ge-0-0-3"); got != "10000:e1:00.0" {
		t.Fatalf("PCIAddrForNetdevIn = %q, want 10000:e1:00.0", got)
	}
	for _, bad := range []string{"", ".", "..", "../net/ge-0-0-3", "a/b", "nonexistent"} {
		if got := PCIAddrForNetdevIn(root, bad); got != "" {
			t.Fatalf("PCIAddrForNetdevIn(root, %q) = %q, want \"\"", bad, got)
		}
	}
}
