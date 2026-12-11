package dataplane

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/rlimit"
)

func TestUserspaceShimFastPathMapsAreRebuiltHitlessPins4B(t *testing.T) {
	t.Parallel()

	spec, err := loadRustUserspaceXDP()
	if err != nil {
		t.Fatalf("loadRustUserspaceXDP: %v", err)
	}

	wantMaps := map[string]struct {
		typ        ebpf.MapType
		keySize    uint32
		valueSize  uint32
		maxEntries uint32
	}{
		userspaceLocalBloomMapName: {
			typ:        ebpf.Array,
			keySize:    4,
			valueSize:  40,
			maxEntries: 1,
		},
		userspaceIngressIfacesFastMapName: {
			typ:        ebpf.Array,
			keySize:    4,
			valueSize:  1,
			maxEntries: 4096,
		},
	}

	for name, want := range wantMaps {
		ms, ok := spec.Maps[name]
		if !ok {
			t.Fatalf("embedded shim spec missing map %q", name)
		}
		if ms.Type != want.typ || ms.KeySize != want.keySize || ms.ValueSize != want.valueSize || ms.MaxEntries != want.maxEntries {
			t.Fatalf("map %q spec = (%s key=%d val=%d max=%d), want (%s key=%d val=%d max=%d)",
				name, ms.Type, ms.KeySize, ms.ValueSize, ms.MaxEntries,
				want.typ, want.keySize, want.valueSize, want.maxEntries)
		}
		if !isUserspaceRebuiltCollectionPinMap(name) {
			t.Fatalf("map %q must be in userspaceRebuiltCollectionPinMapNames for hitless upgrades", name)
		}
		if !slices.Contains(userspaceAlwaysResetPinMapNames[:], name) {
			t.Fatalf("map %q must be in userspaceAlwaysResetPinMapNames so stale same-ABI pins are unlinked on load", name)
		}
	}

	// Simulate an incompatible pre-existing live pin for both rebuilt maps;
	// validateUserspaceShimSpecWith must accept the upgrade because rebuilt
	// collection pins are reconciled prior to NewCollectionWithOptions.
	overrides := map[string]userspaceMapABI{
		"userspace_cpumap":                livePinRefABI(spec.Maps["userspace_cpumap"]),
		userspaceLocalBloomMapName:        {Type: ebpf.Array, KeySize: 4, ValueSize: 32, MaxEntries: 1},
		userspaceIngressIfacesFastMapName: {Type: ebpf.Array, KeySize: 4, ValueSize: 1, MaxEntries: 1024},
	}
	if err := validateUserspaceShimSpecWith(spec, pinReaderWithOverride(spec, overrides)); err != nil {
		t.Fatalf("validateUserspaceShimSpecWith rejected rebuilt fast-path maps: %v", err)
	}
}

func TestUserspaceShimAlwaysResetPinsUnlinkStaleSameABIPins4B(t *testing.T) {
	spec, err := loadRustUserspaceXDP()
	if err != nil {
		t.Fatalf("loadRustUserspaceXDP: %v", err)
	}

	t.Run("unprivileged temp dir unlinks accelerator pins and preserves bystanders", func(t *testing.T) {
		dir := t.TempDir()
		fastPin := filepath.Join(dir, userspaceIngressIfacesFastMapName)
		bloomPin := filepath.Join(dir, userspaceLocalBloomMapName)
		bystanderPin := filepath.Join(dir, userspaceIngressIfacesMapName)

		for _, p := range []string{fastPin, bloomPin, bystanderPin} {
			if err := os.WriteFile(p, []byte("stale-pin"), 0600); err != nil {
				t.Fatalf("seed %s: %v", p, err)
			}
		}

		if err := resetUserspaceAlwaysResetPins(dir, spec); err != nil {
			t.Fatalf("resetUserspaceAlwaysResetPins: %v", err)
		}

		for _, p := range []string{fastPin, bloomPin} {
			if _, statErr := os.Stat(p); !os.IsNotExist(statErr) {
				t.Fatalf("expected always-reset pin %s to be unlinked, statErr=%v", p, statErr)
			}
		}
		if _, statErr := os.Stat(bystanderPin); statErr != nil {
			t.Fatalf("bystander pin %s was unexpectedly removed: %v", bystanderPin, statErr)
		}

		// Idempotent when pins are already absent.
		if err := resetUserspaceAlwaysResetPins(dir, spec); err != nil {
			t.Fatalf("second resetUserspaceAlwaysResetPins on absent pins: %v", err)
		}
	})

	t.Run("real bpffs unlinks same-ABI pins so new maps start zeroed while old fds keep data", func(t *testing.T) {
		if err := rlimit.RemoveMemlock(); err != nil {
			t.Skipf("RemoveMemlock (needs root): %v", err)
		}
		dir := filepath.Join("/sys/fs/bpf", fmt.Sprintf("xpf-test-4b-reset-%d", os.Getpid()))
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Skipf("create bpffs test dir %s (needs root+bpffs): %v", dir, err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(dir) })

		fastSpec := spec.Maps[userspaceIngressIfacesFastMapName].Copy()
		fastSpec.Pinning = ebpf.PinByName
		oldFast, err := ebpf.NewMapWithOptions(fastSpec, ebpf.MapOptions{PinPath: dir})
		if err != nil {
			t.Skipf("create+pin %s (needs root): %v", userspaceIngressIfacesFastMapName, err)
		}
		defer oldFast.Close()
		if err := oldFast.Update(uint32(7), uint8(0x81), ebpf.UpdateAny); err != nil {
			t.Fatalf("seed old fast map: %v", err)
		}

		bloomSpec := spec.Maps[userspaceLocalBloomMapName].Copy()
		bloomSpec.Pinning = ebpf.PinByName
		oldBloom, err := ebpf.NewMapWithOptions(bloomSpec, ebpf.MapOptions{PinPath: dir})
		if err != nil {
			t.Fatalf("create+pin %s: %v", userspaceLocalBloomMapName, err)
		}
		defer oldBloom.Close()
		staleBloom := make([]byte, 40)
		staleBloom[32] = 1 // Populated = 1
		if err := oldBloom.Update(uint32(0), staleBloom, ebpf.UpdateAny); err != nil {
			t.Fatalf("seed old bloom map: %v", err)
		}

		if err := resetUserspaceAlwaysResetPins(dir, spec); err != nil {
			t.Fatalf("resetUserspaceAlwaysResetPins: %v", err)
		}
		for _, name := range userspaceAlwaysResetPinMapNames {
			pinPath := filepath.Join(dir, name)
			if _, statErr := os.Stat(pinPath); !os.IsNotExist(statErr) {
				t.Fatalf("same-ABI pin %s still exists after reset: statErr=%v", pinPath, statErr)
			}
		}

		// Re-creating via PinByName yields fresh zeroed maps (transparent fallback).
		newFast, err := ebpf.NewMapWithOptions(fastSpec, ebpf.MapOptions{PinPath: dir})
		if err != nil {
			t.Fatalf("recreate %s: %v", userspaceIngressIfacesFastMapName, err)
		}
		defer func() {
			_ = newFast.Unpin()
			_ = newFast.Close()
		}()
		var gotFast uint8
		if err := newFast.Lookup(uint32(7), &gotFast); err != nil {
			t.Fatalf("lookup new fast map: %v", err)
		}
		if gotFast != 0 {
			t.Fatalf("new fast map slot 7 = %#x, want 0 (fresh zeroed fallback)", gotFast)
		}

		newBloom, err := ebpf.NewMapWithOptions(bloomSpec, ebpf.MapOptions{PinPath: dir})
		if err != nil {
			t.Fatalf("recreate %s: %v", userspaceLocalBloomMapName, err)
		}
		defer func() {
			_ = newBloom.Unpin()
			_ = newBloom.Close()
		}()
		gotBloom := make([]byte, 40)
		if err := newBloom.Lookup(uint32(0), &gotBloom); err != nil {
			t.Fatalf("lookup new bloom map: %v", err)
		}
		if gotBloom[32] != 0 {
			t.Fatalf("new bloom Populated byte = %d, want 0 (fresh zeroed fallback)", gotBloom[32])
		}

		// Old map fds (modeling an already-attached XDP program) keep their live values.
		var oldFastVal uint8
		if err := oldFast.Lookup(uint32(7), &oldFastVal); err != nil || oldFastVal != 0x81 {
			t.Fatalf("old fast map slot 7 = (%#x, err=%v), want 0x81", oldFastVal, err)
		}
		oldBloomVal := make([]byte, 40)
		if err := oldBloom.Lookup(uint32(0), &oldBloomVal); err != nil || oldBloomVal[32] != 1 {
			t.Fatalf("old bloom Populated = (%d, err=%v), want 1", oldBloomVal[32], err)
		}
	})
}
