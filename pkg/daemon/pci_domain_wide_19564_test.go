package daemon

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/netname"
)

// #19564: end-to-end hermetic coverage for wide PCI domains (>= 0x10000,
// e.g. Intel VMD 10000:e1:00.0) across PCIAddrFromDevicePath ->
// config.ValidatePCIAddr -> enumeratePCINICs (with numeric PCI ordering) ->
// pciAddrToEnp / deriveKernelName.
//
// FAIL-ON-REVERT: reverting wide-domain support makes PCIAddrFromDevicePath
// return "", ValidatePCIAddr reject 10000:e1:00.0, and enumeratePCINICs drop
// the wide-domain NIC. Reverting numeric PCI sort misorders 10000:e1:00.0
// ahead of 2000:01:00.0.
func TestWideDomainPipeline19564(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "class", "net")
	devs := []struct {
		name   string
		hw     string
		driver string
	}{
		{"enP65536p225s0", filepath.Join(base, "devices", "pci10000:e0", "10000:e0:01.0", "10000:e1:00.0"), "ice"},
		{"enP65536p1s0", filepath.Join(base, "devices", "pci10000:00", "10000:01:00.0"), "ice"},
		{"enP8192p1s0", filepath.Join(base, "devices", "pci2000:00", "2000:01:00.0"), "ice"},
		{"enp8s0", filepath.Join(base, "devices", "pci0000:00", "0000:08:00.0"), "igb"},
		{"virtioWide", filepath.Join(base, "devices", "pci10000:00", "10000:00:03.0", "virtio0"), "virtio_net"},
	}
	for _, d := range devs {
		if err := os.MkdirAll(d.hw, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(root, d.name), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(d.hw, filepath.Join(root, d.name, "device")); err != nil {
			t.Fatal(err)
		}
		drvDir := filepath.Join(base, "drivers", d.driver)
		if err := os.MkdirAll(drvDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(drvDir, filepath.Join(root, d.name, "device", "driver")); err != nil && !os.IsExist(err) {
			t.Fatal(err)
		}
	}

	// Step 1: PCIAddrFromDevicePath -> ValidatePCIAddr -> deriveKernelName
	// (hermetic sysfs tree, no altnames -> exercises real PCIAddrForNetdevIn ->
	// EvalSymlinks -> PCIAddrFromDevicePath -> pciAddrToEnp -> FromPCIAddr).
	extracted := netname.PCIAddrFromDevicePath(devs[0].hw)
	if extracted != "10000:e1:00.0" {
		t.Fatalf("PCIAddrFromDevicePath(%q) = %q, want 10000:e1:00.0", devs[0].hw, extracted)
	}
	if err := config.ValidatePCIAddr(extracted); err != nil {
		t.Fatalf("ValidatePCIAddr(%q) failed: %v", extracted, err)
	}
	oldRoot := sysClassNetRoot
	sysClassNetRoot = root
	t.Cleanup(func() { sysClassNetRoot = oldRoot })
	origMF := pciMultifunctionFn
	pciMultifunctionFn = func(string) bool { return false }
	t.Cleanup(func() { pciMultifunctionFn = origMF })
	withAltNames(t, map[string][]string{}) // force sysfs PCI fallback

	if got := deriveKernelName("enP65536p225s0"); got != "enP65536p225s0" {
		t.Fatalf("deriveKernelName(10000:e1:00.0) = %q, want enP65536p225s0", got)
	}
	if got := deriveKernelName("virtioWide"); got != "enP65536p0s3" {
		t.Fatalf("deriveKernelName(10000:00:03.0/virtio0) = %q, want enP65536p0s3", got)
	}
	pciMultifunctionFn = func(string) bool { return true }
	// 10000:01:00.0 multifunc -> "enP65536p1s0f0" (14B <= IFNAMSIZ-1).
	if got := deriveKernelName("enP65536p1s0"); got != "enP65536p1s0f0" {
		t.Fatalf("deriveKernelName(10000:01:00.0, multifunc) = %q, want enP65536p1s0f0", got)
	}
	// 10000:e1:00.0 multifunc -> "enP65536p225s0f0" (16B > IFNAMSIZ-1): fail closed "".
	if got := deriveKernelName("enP65536p225s0"); got != "" {
		t.Fatalf("deriveKernelName(10000:e1:00.0, multifunc) = %q, want \"\" (16B exceeds IFNAMSIZ-1)", got)
	}

	// Step 2: bootstrap lifeline keeps wide-domain PCI identity.
	rec, ok := lifelineRecordFromParts(extracted, "02:10:00:00:e1:00")
	if !ok || rec.PCIAddr != "10000:e1:00.0" || rec.MAC != "02:10:00:00:e1:00" {
		t.Fatalf("lifelineRecordFromParts(%q) = %+v, ok=%v", extracted, rec, ok)
	}

	// Step 3: enumeratePCINICs keeps wide-domain NICs (virtio first, then
	// hardware in numeric PCI order: 0000 < 2000 < 10000:01 < 10000:e1).
	nics, err := enumeratePCINICs()
	if err != nil {
		t.Fatalf("enumeratePCINICs: %v", err)
	}
	wantAddrs := []string{"10000:00:03.0", "0000:08:00.0", "2000:01:00.0", "10000:01:00.0", "10000:e1:00.0"}
	if len(nics) != len(wantAddrs) {
		t.Fatalf("enumeratePCINICs returned %d NICs (%+v), want %d", len(nics), nics, len(wantAddrs))
	}
	for i, want := range wantAddrs {
		if nics[i].busAddr != want {
			t.Fatalf("nics[%d].busAddr = %q, want %q (all: %+v)", i, nics[i].busAddr, want, nics)
		}
	}
}
