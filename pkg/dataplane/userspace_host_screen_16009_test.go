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

// TestUserspaceHostScreenPinUpgradeAndFallbackStatsResize16009 verifies the
// hitless N-1 <-> N pin lifecycle for #16009:
//  1. `userspace_host_screen` exists in the embedded shim as HashMap<u32, u16>
//     (KeySize=4, ValueSize=2, MaxEntries=65536, Flags=0).
//  2. `userspace_host_screen` is registered in `userspacePinnedShimMaps()`,
//     `userspaceRebuiltCollectionPinMapNames`, and `userspaceAlwaysResetPinMapNames`.
//  3. `userspace_fallback_stats` has MaxEntries=23 (appended slots 21/22) and
//     a pre-#16009 pinned 21-slot `userspace_fallback_stats` plus absent or
//     incompatible `userspace_host_screen` pass `validateUserspaceShimSpecWith`
//     (and rollback 23 -> 21 passes too).
//  4. `resetUserspaceAlwaysResetPins` unlinks stale `userspace_host_screen`
//     pins while preserving state-bearing pins (`userspace_ctrl`,
//     `userspace_sessions`), and live open old fds retain their rows untouched.
func TestUserspaceHostScreenPinUpgradeAndFallbackStatsResize16009(t *testing.T) {
	spec, err := loadRustUserspaceXDP()
	if err != nil {
		t.Fatalf("loadRustUserspaceXDP: %v", err)
	}

	hostSpec, ok := spec.Maps[userspaceHostScreenMapName]
	if !ok {
		t.Fatalf("embedded shim spec missing %q", userspaceHostScreenMapName)
	}
	if hostSpec.Type != ebpf.Hash || hostSpec.KeySize != 4 || hostSpec.ValueSize != 2 || hostSpec.MaxEntries != 65536 || hostSpec.Flags != 0 {
		t.Fatalf("%s spec = (%s key=%d val=%d max=%d flags=%#x), want (Hash key=4 val=2 max=65536 flags=0)",
			userspaceHostScreenMapName, hostSpec.Type, hostSpec.KeySize, hostSpec.ValueSize, hostSpec.MaxEntries, hostSpec.Flags)
	}

	fbSpec, ok := spec.Maps[userspaceFallbackStatsMapName]
	if !ok {
		t.Fatalf("embedded shim spec missing %q", userspaceFallbackStatsMapName)
	}
	if fbSpec.Type != ebpf.PerCPUArray || fbSpec.KeySize != 4 || fbSpec.ValueSize != 8 || fbSpec.MaxEntries != 23 {
		t.Fatalf("%s spec = (%s key=%d val=%d max=%d), want (PerCPUArray key=4 val=8 max=23)",
			userspaceFallbackStatsMapName, fbSpec.Type, fbSpec.KeySize, fbSpec.ValueSize, fbSpec.MaxEntries)
	}

	if !slices.Contains(userspacePinnedShimMaps(), userspaceHostScreenMapName) {
		t.Fatalf("%q must be in userspacePinnedShimMaps()", userspaceHostScreenMapName)
	}
	if !isUserspaceRebuiltCollectionPinMap(userspaceHostScreenMapName) {
		t.Fatalf("%q must be in userspaceRebuiltCollectionPinMapNames", userspaceHostScreenMapName)
	}
	if !slices.Contains(userspaceAlwaysResetPinMapNames[:], userspaceHostScreenMapName) {
		t.Fatalf("%q must be in userspaceAlwaysResetPinMapNames", userspaceHostScreenMapName)
	}

	t.Run("N-1 to N upgrade with 21-slot fallback_stats and absent host_screen passes preflight", func(t *testing.T) {
		baseReader := pinReaderWithOverride(spec, map[string]userspaceMapABI{
			"userspace_cpumap":            livePinRefABI(spec.Maps["userspace_cpumap"]),
			userspaceFallbackStatsMapName: {Type: ebpf.PerCPUArray, KeySize: 4, ValueSize: 8, MaxEntries: 21},
		})
		absentHostReader := func(path string) (userspaceMapABI, bool, error) {
			if filepath.Base(path) == userspaceHostScreenMapName {
				return userspaceMapABI{}, false, nil
			}
			return baseReader(path)
		}
		if err := validateUserspaceShimSpecWith(spec, absentHostReader); err != nil {
			t.Fatalf("N-1 -> N upgrade rejected by validateUserspaceShimSpecWith: %v", err)
		}
	})

	t.Run("N to N-1 rollback with 23-slot fallback_stats against 21-slot spec passes preflight", func(t *testing.T) {
		oldSpec := spec.Copy()
		oldSpec.Maps[userspaceFallbackStatsMapName].MaxEntries = 21
		delete(oldSpec.Maps, userspaceHostScreenMapName)

		reader := pinReaderWithOverride(spec, map[string]userspaceMapABI{
			"userspace_cpumap":            livePinRefABI(spec.Maps["userspace_cpumap"]),
			userspaceFallbackStatsMapName: {Type: ebpf.PerCPUArray, KeySize: 4, ValueSize: 8, MaxEntries: 23},
		})
		if err := validateUserspaceShimSpecWith(oldSpec, reader); err != nil {
			t.Fatalf("N -> N-1 rollback rejected by validateUserspaceShimSpecWith: %v", err)
		}
	})

	t.Run("unprivileged resetUserspaceAlwaysResetPins unlinks host_screen and keeps state maps", func(t *testing.T) {
		dir := t.TempDir()
		hostPin := filepath.Join(dir, userspaceHostScreenMapName)
		ctrlPin := filepath.Join(dir, "userspace_ctrl")
		for _, p := range []string{hostPin, ctrlPin} {
			if err := os.WriteFile(p, []byte("pin"), 0600); err != nil {
				t.Fatalf("seed %s: %v", p, err)
			}
		}
		if err := resetUserspaceAlwaysResetPins(dir, spec); err != nil {
			t.Fatalf("resetUserspaceAlwaysResetPins: %v", err)
		}
		if _, statErr := os.Stat(hostPin); !os.IsNotExist(statErr) {
			t.Fatalf("expected %s to be unlinked, statErr=%v", hostPin, statErr)
		}
		if _, statErr := os.Stat(ctrlPin); statErr != nil {
			t.Fatalf("state-bearing %s was unexpectedly removed: %v", ctrlPin, statErr)
		}
	})

	t.Run("real bpffs N->N-1->N stale host_screen pin resets empty while old fd keeps rows", func(t *testing.T) {
		if err := rlimit.RemoveMemlock(); err != nil {
			t.Skipf("RemoveMemlock (needs root): %v", err)
		}
		dir := filepath.Join("/sys/fs/bpf", fmt.Sprintf("xpf-test-16009-reset-%d", os.Getpid()))
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Skipf("create bpffs test dir %s (needs root+bpffs): %v", dir, err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(dir) })

		pinSpec := hostSpec.Copy()
		pinSpec.Pinning = ebpf.PinByName
		oldMap, err := ebpf.NewMapWithOptions(pinSpec, ebpf.MapOptions{PinPath: dir})
		if err != nil {
			t.Skipf("create+pin %s (needs root): %v", userspaceHostScreenMapName, err)
		}
		defer oldMap.Close()

		zoneKey := uint32(777)
		if err := oldMap.Update(zoneKey, uint16(0x01FF), ebpf.UpdateAny); err != nil {
			t.Fatalf("seed old %s: %v", userspaceHostScreenMapName, err)
		}

		if err := resetUserspaceAlwaysResetPins(dir, spec); err != nil {
			t.Fatalf("resetUserspaceAlwaysResetPins: %v", err)
		}
		if _, statErr := os.Stat(filepath.Join(dir, userspaceHostScreenMapName)); !os.IsNotExist(statErr) {
			t.Fatalf("stale %s pin still exists after reset: statErr=%v", userspaceHostScreenMapName, statErr)
		}

		newMap, err := ebpf.NewMapWithOptions(pinSpec, ebpf.MapOptions{PinPath: dir})
		if err != nil {
			t.Fatalf("recreate %s: %v", userspaceHostScreenMapName, err)
		}
		defer func() {
			_ = newMap.Unpin()
			_ = newMap.Close()
		}()

		var val uint16
		if err := newMap.Lookup(zoneKey, &val); err == nil {
			t.Fatalf("new %s inherited stale row zone=%d val=%#x", userspaceHostScreenMapName, zoneKey, val)
		}
		if err := oldMap.Lookup(zoneKey, &val); err != nil || val != 0x01FF {
			t.Fatalf("old %s fd lost row after reset: val=%#x err=%v", userspaceHostScreenMapName, val, err)
		}

		// Also test real bpffs reconcileRebuiltCollectionPin for 21 -> 23 userspace_fallback_stats!
		oldFbSpec := fbSpec.Copy()
		oldFbSpec.MaxEntries = 21
		oldFbSpec.Pinning = ebpf.PinByName
		oldFb, err := ebpf.NewMapWithOptions(oldFbSpec, ebpf.MapOptions{PinPath: dir})
		if err != nil {
			t.Fatalf("create old 21-slot %s: %v", userspaceFallbackStatsMapName, err)
		}
		defer oldFb.Close()

		fbPin := filepath.Join(dir, userspaceFallbackStatsMapName)
		if err := reconcileRebuiltCollectionPin(fbPin, fbSpec); err != nil {
			t.Fatalf("reconcileRebuiltCollectionPin 21->23: %v", err)
		}
		if _, statErr := os.Stat(fbPin); !os.IsNotExist(statErr) {
			t.Fatalf("incompatible 21-slot %s pin was not unlinked: statErr=%v", fbPin, statErr)
		}
		newFbSpec := fbSpec.Copy()
		newFbSpec.Pinning = ebpf.PinByName
		newFb, err := ebpf.NewMapWithOptions(newFbSpec, ebpf.MapOptions{PinPath: dir})
		if err != nil {
			t.Fatalf("create new 23-slot %s: %v", userspaceFallbackStatsMapName, err)
		}
		defer func() {
			_ = newFb.Unpin()
			_ = newFb.Close()
		}()
		info, err := newFb.Info()
		if err != nil || info.MaxEntries != 23 {
			t.Fatalf("recreated %s MaxEntries=%v err=%v, want 23", userspaceFallbackStatsMapName, info.MaxEntries, err)
		}
	})
}
